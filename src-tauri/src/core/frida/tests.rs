//! Behavioural tests for the session engine, at its public interface.
//!
//! Every case drives a **stub CLI** registered with [`FakePlatform`]: a host
//! script that switches on the serial it was given, so no test needs Frida, a
//! device, or a rooted phone. The stub is the whole point — it is spawned,
//! scanned, truncated, and terminated by the same code a real `frida` run uses.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use super::stream::{MAX_LINE_BYTES, TRUNCATION_MARKER};
use super::temp::STALE_AFTER;
use super::{
    CliResolver, ExitReason, Frida, InjectMode, Limits, SessionId, SessionInfo, StartRequest,
    TargetKind,
};
use crate::core::script_params::ParamValues;
use crate::error::{AppError, ErrorCode};
use crate::events::{EventName, LogStream, SessionState};
use crate::platform::fake::FakePlatform;
use crate::platform::Platform as _;

/// The stub's behaviour: two lines and a zero exit.
const COMPLETED: &str = "ok";
/// The stub's behaviour: one stderr line and exit code 7.
const FAILED: &str = "fail";
/// The stub's behaviour: keep running until it is stopped.
const BLOCKING: &str = "block";
/// The stub's behaviour: five numbered stdout lines.
const MANY: &str = "many";
/// The stub's behaviour: one long line, then one short line.
const LONG_LINE: &str = "longline";

/// A script that declares one required parameter, so rendering is observable.
const PARAMETERISED: &str = "/* @frida-gui {\"parameters\":[{\"name\":\"pkg\",\"type\":\"string\",\"required\":true}]} */\nJava.perform(function () { attach({{pkg}}); });";

/// The stub CLI: a `cmd` batch on Windows, an `sh` script elsewhere.
///
/// The serial is `%2`/`$2` because the engine always writes `-D <serial>` first,
/// which makes every behaviour reachable from a plain [`StartRequest`].
#[cfg(windows)]
const STUB_CLI: &str = r#"@echo off
if "%~2"=="ok" goto ok
if "%~2"=="fail" goto fail
if "%~2"=="block" goto block
if "%~2"=="many" goto many
if "%~2"=="longline" goto longline
if "%~2"=="banner" goto banner
if "%~2"=="connecting" goto connecting
if "%~2"=="attachfail" goto attachfail
if "%~2"=="env" goto env
exit /b 2
:ok
>&2 echo helper stderr
echo helper stdout
exit /b 0
:fail
>&2 echo helper boom
exit /b 7
:block
ping -n 60 127.0.0.1 >nul
exit /b 0
:many
for /L %%i in (1,1,5) do @echo line-%%i
exit /b 0
:longline
echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
echo after
exit /b 0
:banner
echo ____
echo Connected to USB device Pixel
echo hello from the script
exit /b 0
:connecting
echo Connected to USB device Pixel
ping -n 60 127.0.0.1 >nul
exit /b 0
:attachfail
echo Failed to attach: unable to find process with pid 4242
exit /b 0
:env
echo enc=%PYTHONIOENCODING%
echo utf8=%PYTHONUTF8%
exit /b 0
"#;

#[cfg(unix)]
const STUB_CLI: &str = r#"#!/bin/sh
case "$2" in
ok)
  echo "helper stdout"
  echo "helper stderr" 1>&2
  exit 0
  ;;
fail)
  echo "helper boom" 1>&2
  exit 7
  ;;
block)
  sleep 30
  exit 0
  ;;
many)
  i=1
  while [ "$i" -le 5 ]; do
    echo "line-$i"
    i=$((i + 1))
  done
  exit 0
  ;;
longline)
  printf '%s\n' "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
  echo "after"
  exit 0
  ;;
*)
  exit 2
  ;;
esac
"#;

/// The structured runner a bridge-mode test pairs with its CLI.
///
/// It answers the protocol the embedded `bridge.py` speaks — a ready frame, one
/// `send`, one error log, and one `rpc_result` per stdin command — so the Rust
/// side is exercised end to end without Frida, a device, or Python. Command ids
/// are `r1`, `r2`, … in order, which is exactly what the engine generates.
#[cfg(windows)]
const BRIDGE_STUB: &str = r#"@echo off
setlocal enabledelayedexpansion
if "%~1"=="-c" exit /b 0
echo __FG_EVENT__:{"type":"ready","pid":4242,"exports":["ping","echo_name"]}
echo __FG_EVENT__:{"type":"send","payload":{"text":"\u5df2\u6ce8\u5165","n":1},"dataBase64":"AAEC","dataBytes":3,"dataTruncated":false}
echo __FG_EVENT__:{"type":"log","level":"error","text":"\u811a\u672c\u629b\u51fa\u5f02\u5e38"}
set "line="
set /p line=
if not defined line goto done
if not "!line:list_exports=!"=="!line!" (
  echo __FG_EVENT__:{"type":"rpc_result","id":"r1","ok":true,"result":["ping","echo_name"]}
  goto done
)
if not "!line:eval=!"=="!line!" (
  echo __FG_EVENT__:{"type":"rpc_result","id":"r1","ok":true,"result":42}
  goto done
)
if not "!line:stop=!"=="!line!" goto done
echo __FG_EVENT__:{"type":"rpc_result","id":"r1","ok":true,"result":{"method":"ping"}}
:done
exit /b 0
"#;

#[cfg(unix)]
const BRIDGE_STUB: &str = r#"#!/bin/sh
if [ "$1" = "-c" ]; then exit 0; fi
emit() { printf '%s\n' "$1"; }
emit '__FG_EVENT__:{"type":"ready","pid":4242,"exports":["ping","echo_name"]}'
emit '__FG_EVENT__:{"type":"send","payload":{"text":"已注入","n":1},"dataBase64":"AAEC","dataBytes":3,"dataTruncated":false}'
emit '__FG_EVENT__:{"type":"log","level":"error","text":"脚本抛出异常"}'
n=0
while IFS= read -r line; do
  n=$((n + 1))
  case "$line" in
    *'"cmd":"list_exports"'*)
      emit "{\"type\":\"rpc_result\",\"id\":\"r$n\",\"ok\":true,\"result\":[\"ping\",\"echo_name\"]}"
      ;;
    *'"cmd":"eval"'*)
      emit "{\"type\":\"rpc_result\",\"id\":\"r$n\",\"ok\":true,\"result\":42}"
      ;;
    *'"cmd":"stop"'*)
      exit 0
      ;;
    *'"cmd":"rpc"'*)
      emit "{\"type\":\"rpc_result\",\"id\":\"r$n\",\"ok\":true,\"result\":{\"method\":\"ping\"}}"
      ;;
  esac
done
exit 0
"#;

/// An isolated engine, its fake platform, and its recorded events.
struct Harness {
    platform: Arc<FakePlatform>,
    sink: Arc<crate::events::RecordingEventSink>,
    frida: Frida,
}

impl Harness {
    fn new() -> Self {
        Self::with_limits(Limits::default())
    }

    fn with_limits(limits: Limits) -> Self {
        Self::at(FakePlatform::new(), limits)
    }

    /// An engine whose CLI owns an interpreter that speaks the bridge protocol.
    fn bridge() -> Self {
        Self::bridge_with(BRIDGE_STUB)
    }

    /// A bridge engine whose interpreter emits `stub` instead of the happy path.
    fn bridge_with(stub: &str) -> Self {
        let platform = FakePlatform::new();
        let _ = platform.set_command_script("frida", STUB_CLI);
        let cli = platform.write_executable("bin", "frida");
        let _ = platform.set_command_script("python3", stub);
        let _ = platform.write_executable("bin", "python3");

        Self::from_parts(platform, cli, Limits::default())
    }

    fn at(platform: FakePlatform, limits: Limits) -> Self {
        // The resolved CLI is a fixture; `Platform::command` routes it to the
        // registered stub, so the file's own contents never run.
        let _ = platform.set_command_script("frida", STUB_CLI);
        let cli = platform.write_executable("bin", "frida");

        Self::from_parts(platform, cli, limits)
    }

    fn from_parts(platform: FakePlatform, cli: PathBuf, limits: Limits) -> Self {
        let platform = Arc::new(platform);

        let sink = Arc::new(crate::events::RecordingEventSink::new());
        let frida = Frida::with_limits(
            Arc::clone(&platform) as Arc<dyn crate::platform::Platform>,
            Arc::new(super::FixedCli::new(cli)),
            Arc::clone(&sink) as Arc<dyn crate::events::EventSink>,
            limits,
        );

        Self {
            platform,
            sink,
            frida,
        }
    }

    fn sink(&self) -> &crate::events::RecordingEventSink {
        &self.sink
    }

    fn request(serial: &str) -> StartRequest {
        StartRequest::new(
            serial,
            InjectMode::Attach,
            TargetKind::Pid,
            "4242",
            "console.log('test');",
        )
    }

    async fn start(&self, serial: &str) -> SessionInfo {
        self.start_with(Self::request(serial)).await
    }

    async fn start_with(&self, request: StartRequest) -> SessionInfo {
        self.frida
            .start(request)
            .await
            .expect("the stub session starts")
    }

    /// The directory this process writes hook scripts into.
    fn process_dir(&self) -> PathBuf {
        self.platform
            .temp_dir()
            .expect("temp dir")
            .join(format!("process-{}", std::process::id()))
    }

    /// Hook scripts currently on disk, sorted for a deterministic assertion.
    fn hook_scripts(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(self.process_dir()) else {
            return Vec::new();
        };

        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "js"))
            .collect();
        paths.sort();

        paths
    }

    fn info(&self, id: &SessionId) -> SessionInfo {
        self.frida
            .list()
            .into_iter()
            .find(|info| &info.session_id == id)
            .unwrap_or_else(|| panic!("session {id} is not listed"))
    }

    /// Every `session:log` payload in emission order, for one session.
    fn log_events(&self, id: &SessionId) -> Vec<Value> {
        self.sink()
            .events()
            .into_iter()
            .filter(|event| event.name() == EventName::SessionLog)
            .map(|event| event.into_body())
            .filter(|body| body["sessionId"] == json!(id.as_str()))
            .collect()
    }

    /// Every `session:updated` payload in emission order, for one session.
    fn updated_events(&self, id: &SessionId) -> Vec<Value> {
        self.sink()
            .events()
            .into_iter()
            .filter(|event| event.name() == EventName::SessionUpdated)
            .map(|event| event.into_body())
            .filter(|body| body["sessionId"] == json!(id.as_str()))
            .collect()
    }
}

/// A sink that pauses the supervisor inside the window a stop can race.
///
/// `finalise` writes the terminal state, then publishes it, then signals the
/// teardown. The publish step is where this sink blocks, so a test can land a
/// `stop` call while the session already reports `exited` but nothing has been
/// signalled yet — the exact window the old unconditional state write corrupted.
struct GateSink {
    inner: Arc<crate::events::RecordingEventSink>,
    terminal: tokio::sync::mpsc::UnboundedSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl crate::events::EventSink for GateSink {
    fn emit(&self, event: crate::events::Event) {
        let page = event.body();
        let terminal = event.name() == EventName::SessionUpdated
            && matches!(page["state"].as_str(), Some("exited" | "failed"));

        self.inner.emit(event);

        if terminal {
            let _ = self.terminal.send(());
            // Blocks this worker thread until the test has landed its stop. A
            // multi-threaded runtime keeps the other workers running.
            if let Ok(release) = self.release.lock() {
                let _ = release.recv_timeout(Duration::from_secs(20));
            }
        }
    }
}

/// Waits for a session to reach a terminal state.
async fn finished(harness: &Harness, id: &SessionId) -> SessionInfo {
    let deadline = Instant::now() + Duration::from_secs(20);

    loop {
        let info = harness.info(id);
        if matches!(info.state, SessionState::Exited | SessionState::Failed) {
            return info;
        }
        assert!(
            Instant::now() < deadline,
            "session {id} did not finish: {info:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Messages of a session's retained history, in sequence order.
fn messages(entries: &[super::SessionLogEntry]) -> Vec<&str> {
    entries.iter().map(|entry| entry.message.as_str()).collect()
}

#[tokio::test]
async fn a_completed_session_records_output_timing_and_exit_code() {
    let harness = Harness::new();
    let started = harness.start(COMPLETED).await;

    assert_eq!(started.state, SessionState::Running);
    assert_eq!(started.mode, InjectMode::Attach);
    assert_eq!(started.target_kind, TargetKind::Pid);
    assert_eq!(started.script_name, "custom-script");

    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(finished.state, SessionState::Exited);
    assert_eq!(finished.exit_reason, Some(ExitReason::Completed));
    assert_eq!(finished.exit_code, Some(0));
    assert!(
        finished.duration_ms >= 1,
        "a session that ran has a duration: {finished:?}"
    );
    assert!(finished.ended_at.is_some());
    assert!(
        finished.error.is_none(),
        "a completed session carries no error"
    );
    assert_eq!(finished.log_count, 2);

    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("the history is retained");
    assert_eq!(logs.len(), 2);
    assert_eq!(
        logs.iter().map(|entry| entry.sequence).collect::<Vec<_>>(),
        [1, 2],
        "sequence numbers are per session and contiguous"
    );
    assert!(logs
        .iter()
        .all(|entry| entry.session_id == started.session_id));
    assert!(logs.iter().all(|entry| !entry.timestamp.is_empty()));

    let stdout = logs
        .iter()
        .find(|entry| entry.stream == LogStream::Stdout)
        .expect("the stdout line is retained");
    let stderr = logs
        .iter()
        .find(|entry| entry.stream == LogStream::Stderr)
        .expect("the stderr line is retained");
    assert_eq!(stdout.message, "helper stdout");
    assert_eq!(stderr.message, "helper stderr");

    let names = harness.sink().names();
    assert!(names.contains(&EventName::SessionUpdated));
    assert!(names.contains(&EventName::SessionLog));
    assert!(names.contains(&EventName::AppLog));
}

#[tokio::test]
async fn a_non_zero_exit_is_reported_as_failed_with_its_code() {
    let harness = Harness::new();
    let started = harness.start(FAILED).await;
    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(finished.state, SessionState::Failed);
    assert_eq!(finished.exit_reason, Some(ExitReason::Failed));
    assert_eq!(finished.exit_code, Some(7));
    let error = finished.error.expect("a failure explains itself");
    assert!(error.contains('7'), "{error}");

    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("history");
    assert_eq!(messages(&logs), ["helper boom"]);
    assert_eq!(logs[0].stream, LogStream::Stderr);
    assert_eq!(logs[0].level, crate::events::LogLevel::Error);

    let updated = harness.updated_events(&started.session_id);
    assert_eq!(
        updated.last().and_then(|body| body["state"].as_str()),
        Some("failed"),
        "the final session:updated reports the failed state"
    );
}

#[tokio::test]
async fn concurrent_sessions_never_share_output_or_sequence_numbers() {
    let harness = Harness::new();
    let quiet = harness.start(COMPLETED).await;
    let chatty = harness.start(MANY).await;

    finished(&harness, &quiet.session_id).await;
    finished(&harness, &chatty.session_id).await;

    let quiet_logs = harness
        .frida
        .logs(&quiet.session_id, None)
        .expect("history");
    let chatty_logs = harness
        .frida
        .logs(&chatty.session_id, None)
        .expect("history");

    // Two pipes are read concurrently, so their relative order is not a promise;
    // which session a line belongs to is.
    let mut quiet_messages = messages(&quiet_logs);
    quiet_messages.sort_unstable();
    assert_eq!(quiet_messages, ["helper stderr", "helper stdout"]);
    assert_eq!(
        messages(&chatty_logs),
        ["line-1", "line-2", "line-3", "line-4", "line-5"]
    );
    assert!(quiet_logs
        .iter()
        .all(|entry| entry.session_id == quiet.session_id));
    assert!(chatty_logs
        .iter()
        .all(|entry| entry.session_id == chatty.session_id));
    assert_eq!(
        chatty_logs
            .iter()
            .map(|entry| entry.sequence)
            .collect::<Vec<_>>(),
        [1, 2, 3, 4, 5]
    );

    // The events of one session must be exactly its retained lines, in the same
    // order and under the same sequence, and must never mention the other one.
    for (id, history) in [
        (&quiet.session_id, &quiet_logs),
        (&chatty.session_id, &chatty_logs),
    ] {
        let events = harness.log_events(id);
        assert_eq!(
            events
                .iter()
                .map(|body| body["message"].as_str().expect("a message"))
                .collect::<Vec<_>>(),
            messages(history),
            "session:log events must match the retained history of {id}"
        );
        assert_eq!(
            events
                .iter()
                .map(|body| body["sequence"].as_u64().expect("a sequence"))
                .collect::<Vec<_>>(),
            history
                .iter()
                .map(|entry| entry.sequence)
                .collect::<Vec<_>>()
        );
        assert_eq!(
            events
                .iter()
                .map(|body| body["sequence"].as_u64().expect("a sequence"))
                .collect::<Vec<_>>(),
            (1..=history.len() as u64).collect::<Vec<_>>()
        );
        assert!(events
            .iter()
            .all(|body| body["sessionId"] == json!(id.as_str())));
    }
}

#[tokio::test]
async fn the_retained_ring_evicts_old_lines_by_count() {
    let harness = Harness::with_limits(Limits {
        max_log_entries: 2,
        ..Limits::default()
    });
    let started = harness.start(MANY).await;
    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(finished.log_count, 2);
    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("history");
    assert_eq!(messages(&logs), ["line-4", "line-5"]);
    assert_eq!(
        logs.iter().map(|entry| entry.sequence).collect::<Vec<_>>(),
        [4, 5],
        "eviction keeps the newest lines and never renumbers"
    );
}

#[tokio::test]
async fn the_retained_ring_evicts_old_lines_by_bytes() {
    // Each "line-N" is six bytes, so a seven-byte budget keeps exactly one.
    let harness = Harness::with_limits(Limits {
        max_log_bytes: 7,
        ..Limits::default()
    });
    let started = harness.start(MANY).await;
    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(finished.log_count, 1);
    assert_eq!(
        messages(
            &harness
                .frida
                .logs(&started.session_id, None)
                .expect("history")
        ),
        ["line-5"]
    );
}

#[tokio::test]
async fn oversized_output_is_truncated_and_the_session_still_exits() {
    let harness = Harness::with_limits(Limits {
        max_line_bytes: 8,
        ..Limits::default()
    });
    let started = harness.start(LONG_LINE).await;
    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(
        finished.exit_reason,
        Some(ExitReason::Completed),
        "an oversized line must not block the exit"
    );

    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("history");
    assert_eq!(logs.len(), 2, "the line after the oversized one is kept");
    assert_eq!(
        logs[0].message,
        format!("xxxxxxxx{TRUNCATION_MARKER}"),
        "eight bytes are retained, then the marker"
    );
    assert_eq!(logs[1].message, "after");
}

#[tokio::test]
async fn stopping_a_session_is_idempotent_and_reports_stopped() {
    let harness = Harness::new();
    let started = harness.start(BLOCKING).await;

    let first = harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
    assert_eq!(first.state, SessionState::Exited);
    assert_eq!(first.exit_reason, Some(ExitReason::Stopped));
    assert!(first.ended_at.is_some());
    assert!(first.duration_ms >= 1);
    assert!(first.error.is_none());

    // A second click while the UI still shows a stale snapshot must be a no-op.
    let second = harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("a repeated stop is not an error");
    assert_eq!(second.exit_reason, Some(ExitReason::Stopped));
    assert_eq!(second.exit_code, first.exit_code);
    assert_eq!(second.ended_at, first.ended_at);

    assert_eq!(
        harness.platform.terminated_pids().len(),
        1,
        "the tree is terminated exactly once"
    );
    assert!(
        harness
            .updated_events(&started.session_id)
            .iter()
            .any(|body| body["state"] == json!("stopping")),
        "the stopping state is published before the final snapshot"
    );
}

#[tokio::test]
async fn a_running_session_keeps_its_history_in_the_snapshot() {
    let harness = Harness::new();
    let started = harness.start(MANY).await;

    let deadline = Instant::now() + Duration::from_secs(20);
    while harness.info(&started.session_id).log_count < 5 {
        assert!(Instant::now() < deadline, "the five lines never arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // `logs` supports a catch-up cursor, which is how the drawer merges history.
    let tail = harness
        .frida
        .logs(&started.session_id, Some(3))
        .expect("history");
    assert_eq!(messages(&tail), ["line-4", "line-5"]);
}

#[tokio::test]
async fn parameters_are_rendered_before_the_temp_script_is_written() {
    let harness = Harness::new();
    let mut values = ParamValues::new();
    values.insert("pkg".to_owned(), Value::from("com.example.app"));

    let mut request = Harness::request(BLOCKING);
    request.script_name = "parameters.js".to_owned();
    request.script_source = PARAMETERISED.to_owned();
    request.values = values;

    let started = harness
        .frida
        .start(request)
        .await
        .expect("the session starts");

    let scripts = harness.hook_scripts();
    assert_eq!(scripts.len(), 1, "one temp script exists while it runs");
    let written = std::fs::read_to_string(&scripts[0]).expect("the script is readable");
    assert!(
        written.contains("attach(\"com.example.app\")"),
        "the CLI must receive the rendered literal, got: {written}"
    );
    assert!(
        !written.contains("{{pkg}}"),
        "an unresolved placeholder must never reach the CLI"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = std::fs::metadata(&scripts[0])
            .expect("the script exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "a hook script must stay private");
    }

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");

    assert!(
        !scripts[0].exists(),
        "the temp script is deleted when the session ends"
    );
    assert!(
        !harness.process_dir().exists(),
        "the empty process directory is deleted with its last script"
    );
}

#[tokio::test]
async fn an_unrenderable_request_never_writes_a_script_or_spawns_a_process() {
    let harness = Harness::new();
    let mut request = Harness::request(COMPLETED);
    request.script_source = PARAMETERISED.to_owned();
    // `values` is empty, but the schema requires `pkg`.

    let error = harness
        .frida
        .start(request)
        .await
        .expect_err("required parameter");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(harness.platform.command_calls().is_empty());
    assert!(harness.hook_scripts().is_empty());
}

#[tokio::test]
async fn a_remote_session_records_the_host_and_never_the_token() {
    let harness = Harness::new();
    let mut remote = Harness::request(COMPLETED);
    // The stub CLI switches on the argument that follows the transport flag, so
    // `ok` is what selects its behaviour whether that flag is `-D` or `-H`.
    remote.serial = String::new();
    remote.remote_host = Some(COMPLETED.to_owned());
    remote.token = Some("s3cret-remote-token".to_owned());

    let info = harness.start_with(remote).await;

    assert_eq!(info.serial, format!("remote:{COMPLETED}"));
    assert_eq!(info.remote_host.as_deref(), Some(COMPLETED));

    // The wire DTO is what the webview, an event observer, and a bundle see: the
    // token must not be reachable through any of them.
    let encoded = serde_json::to_value(&info).expect("the DTO serialises");
    assert_eq!(encoded["remoteHost"], json!(COMPLETED));
    assert_eq!(
        encoded.get("token"),
        None,
        "the token is not part of the DTO"
    );
    assert!(
        !encoded.to_string().contains("s3cret-remote-token"),
        "no field leaks the token"
    );

    let emitted = harness
        .sink
        .events()
        .into_iter()
        .map(|event| event.into_body().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !emitted.contains("s3cret-remote-token"),
        "no emitted event leaks the token"
    );
}

#[tokio::test]
async fn a_remote_session_without_a_serial_is_accepted_over_h() {
    let harness = Harness::new();
    let mut remote = Harness::request(COMPLETED);
    remote.serial = "   ".to_owned();
    remote.remote_host = Some(COMPLETED.to_owned());

    let info = harness.start_with(remote).await;

    assert_eq!(info.serial, format!("remote:{COMPLETED}"));
    assert!(
        harness
            .updated_events(&info.session_id)
            .iter()
            .any(|body| body["serial"] == json!(format!("remote:{COMPLETED}"))),
        "the session event carries the remote display key"
    );
}

#[tokio::test]
async fn an_invalid_request_is_refused_before_any_process() {
    let harness = Harness::new();

    let mut blank_serial = Harness::request(COMPLETED);
    blank_serial.serial = "  ".to_owned();
    let error = harness.frida.start(blank_serial).await.expect_err("serial");
    assert_eq!(error.code, ErrorCode::DeviceNotFound);

    let mut blank_script = Harness::request(COMPLETED);
    blank_script.script_source = "   ".to_owned();
    let error = harness.frida.start(blank_script).await.expect_err("script");
    assert_eq!(error.code, ErrorCode::ScriptInvalid);

    let mut spawn_pid = Harness::request(COMPLETED);
    spawn_pid.mode = InjectMode::Spawn;
    let error = harness.frida.start(spawn_pid).await.expect_err("spawn pid");
    assert_eq!(error.code, ErrorCode::TargetNotFound);

    assert!(
        harness.platform.command_calls().is_empty(),
        "no CLI is spawned for an invalid request"
    );
    assert!(harness.hook_scripts().is_empty());
}

#[tokio::test]
async fn a_missing_cli_is_a_toolchain_error() {
    struct Missing;

    impl CliResolver for Missing {
        fn resolve(&self) -> Result<PathBuf, AppError> {
            Err(AppError::toolchain_missing("frida"))
        }
    }

    let platform = Arc::new(FakePlatform::new());
    let frida = Frida::new(
        Arc::clone(&platform) as Arc<dyn crate::platform::Platform>,
        Arc::new(Missing),
        Arc::new(crate::events::NoopEventSink),
    );

    let error = frida
        .start(Harness::request(COMPLETED))
        .await
        .expect_err("no CLI means no session");

    assert_eq!(error.code, ErrorCode::ToolchainMissing);
    assert!(platform.command_calls().is_empty());
}

#[tokio::test]
async fn a_cli_that_cannot_be_spawned_leaves_no_script_behind() {
    let platform = Arc::new(FakePlatform::new());
    let frida = Frida::new(
        Arc::clone(&platform) as Arc<dyn crate::platform::Platform>,
        Arc::new(super::FixedCli::new(platform.root().join("missing-frida"))),
        Arc::new(crate::events::NoopEventSink),
    );

    let error = frida
        .start(Harness::request(COMPLETED))
        .await
        .expect_err("the executable does not exist");
    assert_eq!(error.code, ErrorCode::Internal);

    let hooks: Vec<PathBuf> = std::fs::read_dir(
        platform
            .temp_dir()
            .expect("temp dir")
            .join(format!("process-{}", std::process::id())),
    )
    .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
    .unwrap_or_default();
    assert!(hooks.is_empty(), "a failed spawn must not leak a script");
}

#[tokio::test]
async fn restart_stops_the_running_session_before_starting_a_fresh_one() {
    let harness = Harness::new();
    let first = harness.start(BLOCKING).await;

    let second = harness
        .frida
        .restart(&first.session_id)
        .await
        .expect("the session restarts");

    assert_ne!(second.session_id, first.session_id);
    assert_eq!(second.state, SessionState::Running);
    assert_eq!(second.target, first.target);
    assert_eq!(second.mode, first.mode);
    assert_eq!(second.script_name, first.script_name);

    let previous = harness.info(&first.session_id);
    assert_eq!(previous.state, SessionState::Exited);
    assert_eq!(previous.exit_reason, Some(ExitReason::Stopped));
    assert!(
        previous.ended_at.is_some(),
        "restart must await the teardown, not race it"
    );

    assert_eq!(
        harness
            .frida
            .list()
            .iter()
            .filter(|info| info.state == SessionState::Running)
            .count(),
        1,
        "exactly one CLI may be attached to the target"
    );
    assert_eq!(
        harness.platform.terminated_pids().len(),
        1,
        "the old tree is terminated before the new session starts"
    );

    harness
        .frida
        .stop(&second.session_id)
        .await
        .expect("the replacement stops");
}

#[tokio::test]
async fn stop_all_and_wait_removes_every_temp_script_before_returning() {
    let harness = Harness::new();
    let first = harness.start(BLOCKING).await;
    let second = harness.start(BLOCKING).await;

    assert_eq!(harness.hook_scripts().len(), 2);

    let stopped = harness
        .frida
        .stop_all_and_wait(Duration::from_secs(20))
        .await;

    assert_eq!(stopped, 2);
    assert!(harness.hook_scripts().is_empty());
    assert!(!harness.process_dir().exists());
    for id in [&first.session_id, &second.session_id] {
        let info = harness.info(id);
        assert_eq!(info.exit_reason, Some(ExitReason::Stopped));
    }
}

#[tokio::test]
async fn stop_all_and_wait_deletes_scripts_even_when_the_deadline_passes() {
    // A supervisor that cannot observe the exit inside the deadline models the
    // worst shutdown: the process is gone, but the engine has not confirmed it.
    let harness = Harness::with_limits(Limits {
        poll_interval: Duration::from_secs(3_600),
        ..Limits::default()
    });
    let started = harness.start(BLOCKING).await;
    assert_eq!(harness.hook_scripts().len(), 1);

    // Let the supervisor take its first look and go back to sleep for an hour:
    // the child is still running, so this is the state a shutdown finds when the
    // engine cannot observe the exit inside the deadline.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        harness.info(&started.session_id).state,
        SessionState::Running
    );

    let stopped = harness
        .frida
        .stop_all_and_wait(Duration::from_millis(50))
        .await;

    assert_eq!(stopped, 1);
    assert!(
        harness.hook_scripts().is_empty(),
        "privacy cleanup does not wait for a stuck teardown"
    );
    let abandoned = harness.info(&started.session_id);
    assert_eq!(
        abandoned.exit_reason,
        Some(ExitReason::Cancelled),
        "an unconfirmed shutdown is reported as cancelled, not as a clean stop"
    );
    assert_eq!(abandoned.state, SessionState::Failed);
    assert!(abandoned.ended_at.is_some());
    assert!(harness.sink().names().contains(&EventName::SessionUpdated));
}

#[tokio::test]
async fn completed_history_is_pruned_to_the_newest_entries() {
    let harness = Harness::with_limits(Limits {
        max_history: 2,
        ..Limits::default()
    });

    let mut ids = Vec::new();
    for _ in 0..3 {
        let started = harness.start(COMPLETED).await;
        finished(&harness, &started.session_id).await;
        ids.push(started.session_id);
    }

    let listed = harness.frida.list();
    assert_eq!(
        listed.len(),
        2,
        "history keeps at most two completed sessions"
    );
    assert_eq!(
        listed
            .iter()
            .map(|info| info.session_id.clone())
            .collect::<Vec<_>>(),
        [ids[2].clone(), ids[1].clone()],
        "the newest sessions survive, newest first"
    );
}

#[tokio::test]
async fn clear_history_keeps_the_sessions_that_are_still_running() {
    let harness = Harness::new();
    let running = harness.start(BLOCKING).await;
    let completed = harness.start(COMPLETED).await;
    finished(&harness, &completed.session_id).await;

    assert_eq!(harness.frida.clear_history(), 1);

    let listed = harness.frida.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].session_id, running.session_id);
    assert_eq!(listed[0].state, SessionState::Running);

    harness
        .frida
        .stop(&running.session_id)
        .await
        .expect("the running session stops");
}

#[tokio::test]
async fn stale_temp_scripts_are_pruned_when_the_engine_starts() {
    let platform = FakePlatform::new();
    let directory = platform
        .temp_dir()
        .expect("temp dir")
        .join(format!("process-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("the process directory is created");

    let expired = directory.join("hook-crashed.js");
    let fresh = directory.join("hook-live.js");
    for path in [&expired, &fresh] {
        std::fs::write(path, "secret").expect("the fixture is written");
    }
    let file = std::fs::File::options()
        .write(true)
        .open(&expired)
        .expect("the fixture opens");
    file.set_modified(SystemTime::now() - STALE_AFTER - Duration::from_secs(60))
        .expect("the modification time is set");
    drop(file);

    let _ = platform.set_command_script("frida", STUB_CLI);
    let cli = platform.write_executable("bin", "frida");
    let sink = Arc::new(crate::events::RecordingEventSink::new());

    let _frida = Frida::new(
        Arc::new(platform) as Arc<dyn crate::platform::Platform>,
        Arc::new(super::FixedCli::new(cli)),
        Arc::clone(&sink) as Arc<dyn crate::events::EventSink>,
    );

    assert!(!expired.exists(), "a week-old script is removed at startup");
    assert!(fresh.exists(), "a live script is left alone");
    assert!(
        sink.names().contains(&EventName::AppLog),
        "the pruning is reported"
    );
}

#[tokio::test]
async fn unknown_session_ids_are_session_not_found() {
    let harness = Harness::new();
    let unknown = SessionId::from("s-nope");

    assert_eq!(
        harness
            .frida
            .stop(&unknown)
            .await
            .expect_err("unknown stop")
            .code,
        ErrorCode::SessionNotFound
    );
    assert_eq!(
        harness
            .frida
            .restart(&unknown)
            .await
            .expect_err("unknown restart")
            .code,
        ErrorCode::SessionNotFound
    );
    assert_eq!(
        harness
            .frida
            .logs(&unknown, None)
            .expect_err("unknown logs")
            .code,
        ErrorCode::SessionNotFound
    );
}

#[tokio::test]
async fn the_session_dto_omits_absent_optionals_and_uses_the_documented_strings() {
    let harness = Harness::new();
    let started = harness.start(COMPLETED).await;
    let running = serde_json::to_value(&started).expect("the DTO serialises");

    let keys: Vec<&str> = {
        let mut keys: Vec<&str> = running
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    };
    assert_eq!(
        keys,
        [
            "durationMs",
            "logCount",
            "mode",
            "pid",
            "runner",
            "scriptName",
            "serial",
            "sessionId",
            "startedAt",
            "state",
            "target",
            "targetKind",
        ],
        "a running session has no endedAt, exitReason, exitCode, or error, and          omits the optional pid/values/runner it does not have yet"
    );
    assert_eq!(running["state"], json!("running"));
    assert_eq!(running["mode"], json!("attach"));
    assert_eq!(running["targetKind"], json!("pid"));
    assert_eq!(
        running["pid"],
        json!(4242),
        "a pid target knows its pid before the runner reports one"
    );
    assert_eq!(running["runner"], json!("cli"));
    assert!(
        running.get("values").is_none(),
        "an empty parameter map is omitted, not sent as an empty object"
    );
    assert!(running.get("lastEventAt").is_none());

    let finished = finished(&harness, &started.session_id).await;
    let ended = serde_json::to_value(&finished).expect("the DTO serialises");
    assert_eq!(ended["state"], json!("exited"));
    assert_eq!(ended["exitReason"], json!("completed"));
    assert_eq!(ended["exitCode"], json!(0));
    assert!(ended["endedAt"].is_string());
}

#[tokio::test]
async fn a_long_bounded_line_is_drained_without_deadlocking_the_pump() {
    // The default budget is 16 KiB; the stub writes 100 bytes. This asserts the
    // production default is the documented one and that an un-truncated line is
    // delivered verbatim at that budget.
    assert_eq!(MAX_LINE_BYTES, 16 * 1024);

    let harness = Harness::new();
    let started = harness.start(LONG_LINE).await;
    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(finished.exit_reason, Some(ExitReason::Completed));
    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("history");
    assert_eq!(messages(&logs), ["x".repeat(100), "after".to_owned()]);
}

#[tokio::test]
async fn a_temp_path_containing_a_space_still_spawns_the_stub() {
    // A Windows temp root under a user profile may contain a space; a session
    // that only works on a space-free path is a support ticket waiting to happen.
    let root = std::env::temp_dir().join(format!(
        "frida gui helper spaced {}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    ));
    let harness = Harness::at(FakePlatform::at(root), Limits::default());

    let started = harness.start(COMPLETED).await;
    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(finished.exit_reason, Some(ExitReason::Completed));
    let history = harness
        .frida
        .logs(&started.session_id, None)
        .expect("history");
    let mut logged = messages(&history);
    logged.sort_unstable();
    assert_eq!(logged, ["helper stderr", "helper stdout"]);
}

#[test]
fn the_engine_is_shareable_across_threads() {
    // The workbench keeps one engine in Tauri state and calls it from several
    // commands; that only compiles if the engine is Send + Sync + 'static.
    fn assert_shareable<T: Send + Sync + 'static>() {}

    assert_shareable::<Frida>();
    assert_shareable::<SessionInfo>();
    assert_shareable::<SessionId>();
    assert_shareable::<StartRequest>();
    assert_shareable::<super::SessionLogEntry>();
}

#[tokio::test]
async fn stopping_after_a_natural_exit_keeps_the_completed_verdict() {
    let harness = Harness::new();
    let started = harness.start(COMPLETED).await;
    let finished = finished(&harness, &started.session_id).await;
    assert_eq!(finished.exit_reason, Some(ExitReason::Completed));

    // A stale "Stop" click after the tab already shows the exit must be a no-op:
    // no second teardown, no relabelling, no extra event.
    let stopped = harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("stop stays idempotent");

    assert_eq!(stopped.state, SessionState::Exited);
    assert_eq!(stopped.exit_reason, Some(ExitReason::Completed));
    assert_eq!(stopped.exit_code, Some(0));
    assert_eq!(
        stopped.ended_at, finished.ended_at,
        "the final snapshot must not be rewritten"
    );

    let updates = harness.updated_events(&started.session_id);
    assert!(
        updates
            .iter()
            .all(|body| body["state"] != json!("stopping")),
        "a finished session must never be moved back to stopping: {updates:?}"
    );
    assert_eq!(updates.last().expect("an update")["state"], json!("exited"));
    assert_eq!(harness.platform.terminated_pids().len(), 0);
}

#[tokio::test]
async fn a_stalled_shutdown_cancels_only_the_stalled_session() {
    // A slow supervisor cadence makes the shutdown deadline land while the
    // stalled session is still unconfirmed — deterministically, because the next
    // poll is two seconds away while the deadline is fifty milliseconds.
    let harness = Harness::with_limits(Limits {
        poll_interval: Duration::from_millis(2_000),
        ..Limits::default()
    });

    let clean = harness.start(COMPLETED).await;
    let clean_finished = finished(&harness, &clean.session_id).await;
    assert_eq!(clean_finished.exit_reason, Some(ExitReason::Completed));

    let stalled = harness.start(BLOCKING).await;

    // Let the stalled session's supervisor take its first look and park for the
    // full cadence, so the deadline really does run out.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        harness.info(&stalled.session_id).state,
        SessionState::Running
    );

    let stopped = harness
        .frida
        .stop_all_and_wait(Duration::from_millis(50))
        .await;
    assert_eq!(
        stopped, 1,
        "only the session that was still live is stopped"
    );

    let kept = harness.info(&clean.session_id);
    assert_eq!(kept.state, SessionState::Exited);
    assert_eq!(kept.exit_reason, Some(ExitReason::Completed));
    assert_eq!(kept.exit_code, Some(0));
    assert_eq!(
        kept.ended_at, clean_finished.ended_at,
        "a clean exit must never be rewritten by a shutdown deadline"
    );

    let abandoned = harness.info(&stalled.session_id);
    assert_eq!(abandoned.state, SessionState::Failed);
    assert_eq!(abandoned.exit_reason, Some(ExitReason::Cancelled));
    assert!(
        abandoned.exit_code.is_none(),
        "a cancellation never invents an exit code: {abandoned:?}"
    );
}

#[tokio::test]
async fn restart_refuses_to_spawn_a_second_cli_when_the_first_will_not_stop() {
    let harness = Harness::with_limits(Limits {
        stop_deadline: Duration::from_millis(50),
        poll_interval: Duration::from_secs(3_600),
        ..Limits::default()
    });
    let started = harness.start(BLOCKING).await;

    // Let the supervisor take its first look and park: from here the engine
    // cannot observe the exit inside the deadline.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let commands_before = harness.platform.command_calls().len();

    let error = harness
        .frida
        .restart(&started.session_id)
        .await
        .expect_err("an unconfirmed teardown must not be restarted");

    assert_eq!(error.code, ErrorCode::SpawnTimeout);
    assert!(error.message.contains("not restarted"), "{}", error.message);
    assert_eq!(
        harness.platform.command_calls().len(),
        commands_before,
        "no second CLI may be spawned beside the one still attached"
    );
    assert_eq!(
        harness.frida.list().len(),
        1,
        "a refused restart adds no session"
    );
    assert!(
        !harness.platform.terminated_pids().is_empty(),
        "the old tree is still terminated"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_inside_the_teardown_window_never_reverts_the_terminal_state() {
    let platform = Arc::new(FakePlatform::new());
    let _ = platform.set_command_script("frida", STUB_CLI);
    let cli = platform.write_executable("bin", "frida");

    let recorder = Arc::new(crate::events::RecordingEventSink::new());
    let (terminal_tx, mut terminal_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let sink = Arc::new(GateSink {
        inner: Arc::clone(&recorder),
        terminal: terminal_tx,
        release: std::sync::Mutex::new(release_rx),
    });

    let frida = Frida::new(
        Arc::clone(&platform) as Arc<dyn crate::platform::Platform>,
        Arc::new(super::FixedCli::new(cli)),
        Arc::clone(&sink) as Arc<dyn crate::events::EventSink>,
    );

    let started = frida
        .start(Harness::request(COMPLETED))
        .await
        .expect("the session starts");

    // The supervisor has written and published the terminal state and is paused
    // before signalling the teardown: the session is finished on paper, but no
    // waiter has been told.
    terminal_rx
        .recv()
        .await
        .expect("the terminal update arrives");

    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        release_tx.send(()).expect("the supervisor is released");
    });

    let stopped = frida
        .stop(&started.session_id)
        .await
        .expect("stop is idempotent");
    releaser.await.expect("the releaser finishes");

    assert_eq!(
        stopped.state,
        SessionState::Exited,
        "a stop that lands in the window must not revert a terminal state"
    );
    assert_eq!(stopped.exit_reason, Some(ExitReason::Completed));
    assert_eq!(stopped.exit_code, Some(0));

    let updates: Vec<Value> = recorder
        .events()
        .into_iter()
        .filter(|event| event.name() == EventName::SessionUpdated)
        .map(crate::events::Event::into_body)
        .filter(|body| body["sessionId"] == json!(started.session_id.as_str()))
        .collect();

    assert_eq!(
        updates.last().expect("at least one update")["state"],
        json!("exited")
    );
    assert!(
        !updates
            .iter()
            .any(|body| body["state"] == json!("stopping")),
        "a stop landing after the terminal write must publish nothing: {updates:?}"
    );
}

#[tokio::test]
async fn a_stop_requested_at_shutdown_is_reported_as_stopped_once_confirmed() {
    let harness = Harness::new();
    let started = harness.start(BLOCKING).await;

    // A zero deadline cancels what it cannot confirm right now; the supervisor
    // then observes the kill. The stop was requested, so the confirmed verdict is
    // `stopped` — never a failure the user did not cause.
    let _ = harness.frida.stop_all_and_wait(Duration::ZERO).await;

    let confirmed = harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("stop waits for the confirmed teardown");

    assert_eq!(confirmed.state, SessionState::Exited, "{confirmed:?}");
    assert_eq!(
        confirmed.exit_reason,
        Some(ExitReason::Stopped),
        "{confirmed:?}"
    );
}

/// A bridge stub that fails before the script loads.
#[cfg(windows)]
const BRIDGE_ATTACH_FAIL: &str = r#"@echo off
if "%~1"=="-c" exit /b 0
echo __FG_EVENT__:{"type":"attach_error","message":"unable to connect to remote frida-server","detail":"Traceback (most recent call last):"}
exit /b 1
"#;

#[cfg(unix)]
const BRIDGE_ATTACH_FAIL: &str = r#"#!/bin/sh
printf '%s\n' '__FG_EVENT__:{"type":"attach_error","message":"unable to connect to remote frida-server","detail":"Traceback (most recent call last):"}'
exit 1
"#;

/// A script with two required parameters, so a merge is observable.
const TWO_PARAMS: &str = "/* @frida-gui {\"parameters\":[{\"name\":\"pkg\",\"type\":\"string\",\"required\":true},{\"name\":\"needle\",\"type\":\"string\",\"required\":true}]} */\nJava.perform(function () { attach({{pkg}}, {{needle}}); });";

impl Harness {
    /// A request that names a package, which is what the bridge resolves to a pid.
    fn package_request(serial: &str) -> StartRequest {
        StartRequest::new(
            serial,
            InjectMode::Attach,
            TargetKind::Package,
            "com.example.app",
            "console.log('bridge');",
        )
    }

    /// Retained entries of one type, in sequence order.
    fn entries_of(&self, id: &SessionId, event_type: &str) -> Vec<super::SessionLogEntry> {
        self.frida
            .logs(id, None)
            .expect("the history is retained")
            .into_iter()
            .filter(|entry| entry.event_type.as_deref() == Some(event_type))
            .collect()
    }

    /// Waits up to five seconds for a value the pumps publish asynchronously.
    ///
    /// The bridge publishes `ready` and then keeps reading the frames behind it,
    /// so a test that only waited for `wait_ready` can observe the ready frame
    /// before the frames after it. That is a race in the *test*, not in the
    /// engine: a terminal merges events and history, so "not yet" is not lost.
    async fn eventually<T>(&self, mut probe: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(5);

        loop {
            if let Some(value) = probe() {
                return value;
            }

            assert!(
                Instant::now() < deadline,
                "the pumps never produced the expected value"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The `app:log` payloads this session mirrored.
    fn mirrored(&self, id: &SessionId) -> Vec<Value> {
        let source = format!("frida:{}", id.as_str());

        self.sink()
            .events()
            .into_iter()
            .filter(|event| event.name() == EventName::AppLog)
            .map(|event| event.into_body())
            .filter(|body| body["source"] == json!(source))
            .collect()
    }
}

#[tokio::test]
async fn a_cli_that_owns_an_interpreter_with_frida_runs_on_the_bridge() {
    let harness = Harness::bridge();
    let started = harness.start_with(Harness::package_request("block")).await;

    assert_eq!(
        started.runner.as_deref(),
        Some("bridge"),
        "the structured runner must be preferred: only it can report a pid or an RPC result"
    );

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn a_cli_without_a_sibling_interpreter_stays_on_the_cli_runner() {
    let harness = Harness::new();
    let started = harness.start("banner").await;
    finished(&harness, &started.session_id).await;

    assert_eq!(started.runner.as_deref(), Some("cli"));

    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("the history is retained");
    assert!(
        logs.iter()
            .all(|entry| entry.event_type.as_deref() != Some("ready")),
        "a CLI session has no structured frames: {logs:?}"
    );
    assert!(
        logs.iter()
            .any(|entry| entry.message == "hello from the script"),
        "CLI output is still retained verbatim: {logs:?}"
    );
}

#[tokio::test]
async fn an_interpreter_without_the_frida_module_forces_cli_mode() {
    let platform = FakePlatform::new();
    let _ = platform.set_command_script("frida", STUB_CLI);
    let cli = platform.write_executable("bin", "frida");
    // The interpreter exists, but `import frida` fails, so the bridge must not be
    // used: a runner that cannot import frida cannot run a session at all.
    platform.set_probe(
        "python3",
        crate::platform::fake::ProbeResponse::Fail {
            text: "ModuleNotFoundError: No module named 'frida'".to_owned(),
            code: 1,
        },
    );
    let _ = platform.write_executable("bin", "python3");

    let harness = Harness::from_parts(platform, cli, Limits::default());
    let started = harness.start("block").await;

    assert_eq!(started.runner.as_deref(), Some("cli"));
    assert!(
        harness
            .platform
            .command_calls()
            .iter()
            .any(|program| program.ends_with("python3.exe") || program.ends_with("python3")),
        "the probe must have been attempted"
    );

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn the_bridge_reports_ready_with_the_target_pid_and_structured_events() {
    let harness = Harness::bridge();
    let started = harness.start_with(Harness::package_request("block")).await;

    let ready = harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("the stub runner attaches");

    assert_eq!(
        ready.pid,
        Some(4242),
        "a package target learns its pid from the ready frame"
    );
    assert!(
        harness.info(&started.session_id).last_event_at.is_some(),
        "a structured event is output, not silence"
    );

    let ready_entries: Vec<super::SessionLogEntry> = harness
        .entries_of(&started.session_id, "meta")
        .into_iter()
        .filter(|entry| entry.payload.is_some())
        .collect();
    assert_eq!(ready_entries.len(), 1);
    assert!(ready_entries[0].meta, "the ready banner is chrome");
    assert!(
        ready_entries[0].message.contains("4242"),
        "{}",
        ready_entries[0].message
    );
    assert_eq!(
        ready_entries[0].payload,
        Some(json!({"pid": 4242, "exports": ["ping", "echo_name"]}))
    );

    let send_entries = harness
        .eventually(|| {
            let entries = harness.entries_of(&started.session_id, "send");
            (!entries.is_empty()).then_some(entries)
        })
        .await;
    assert_eq!(send_entries.len(), 1);
    assert_eq!(
        send_entries[0].payload,
        Some(json!({"text": "已注入", "n": 1})),
        "a send() payload is retained structurally and UTF-8 intact"
    );
    assert_eq!(send_entries[0].data_base64.as_deref(), Some("AAEC"));
    assert!(!send_entries[0].meta);

    let errors = harness
        .eventually(|| {
            let entries = harness.entries_of(&started.session_id, "log");
            (!entries.is_empty()).then_some(entries)
        })
        .await;
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].level, crate::events::LogLevel::Error);
    assert_eq!(errors[0].message, "脚本抛出异常");

    let mirrored = harness
        .eventually(|| {
            let mirrored = harness.mirrored(&started.session_id);
            (!mirrored.is_empty()).then_some(mirrored)
        })
        .await;
    assert_eq!(
        mirrored.len(),
        1,
        "an error-level script line must reach app:log: {mirrored:?}"
    );
    assert_eq!(mirrored[0]["message"], json!("脚本抛出异常"));

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn a_bridge_attach_failure_is_an_actionable_error_with_the_runner_message() {
    let harness = Harness::bridge_with(BRIDGE_ATTACH_FAIL);
    let started = harness.start_with(Harness::package_request("block")).await;

    let error = harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect_err("the runner reported an attach failure");

    assert_eq!(error.code, ErrorCode::TargetNotFound);
    assert_eq!(
        error.detail.as_deref(),
        Some("unable to connect to remote frida-server"),
        "the runner's own sentence is what the user needs"
    );
    assert!(
        error.message.contains("com.example.app"),
        "the error names the target: {}",
        error.message
    );

    // The runner exits 1 after reporting, so the cause must survive finalisation:
    // replacing it with "exited with code 1" would throw away the only useful
    // sentence in the report.
    let finished = finished(&harness, &started.session_id).await;
    assert_eq!(finished.state, SessionState::Failed);
    assert_eq!(
        finished.error.as_deref(),
        Some("unable to connect to remote frida-server"),
        "the tab explains itself even after the process is gone"
    );

    let failed = harness.entries_of(&started.session_id, "error");
    assert_eq!(failed.len(), 1);
    assert!(
        failed[0].message.contains("Traceback"),
        "{}",
        failed[0].message
    );
}

#[tokio::test]
async fn a_cli_that_prints_a_prompt_becomes_ready() {
    let harness = Harness::new();
    let started = harness.start("connecting").await;

    let ready = harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("a connected banner is readiness");

    assert_eq!(ready.state, SessionState::Running);
    assert_eq!(ready.runner.as_deref(), Some("cli"));
    assert_eq!(
        ready.pid,
        Some(4242),
        "a pid target knows its pid before the CLI says anything"
    );

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn a_quiet_cli_session_is_accepted_after_the_settle_window() {
    let harness = Harness::new();
    let started = harness.start("block").await;

    // The stub prints nothing at all. A script with no output is silent, not
    // broken, so the session is accepted once the settle window passes.
    let ready = harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("a silent CLI session is running");

    assert_eq!(ready.state, SessionState::Running);
    assert_eq!(ready.runner.as_deref(), Some("cli"));

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn a_cli_that_reports_an_attach_failure_before_ready_is_an_error() {
    let harness = Harness::new();
    let started = harness.start("attachfail").await;

    let error = harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect_err("the CLI printed Failed to attach");

    assert_eq!(error.code, ErrorCode::TargetNotFound);
    assert!(
        error
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("Failed to attach")),
        "{:?}",
        error.detail
    );

    let mirrored = harness.mirrored(&started.session_id);
    assert!(
        mirrored.iter().any(|body| body["message"]
            == json!("Failed to attach: unable to find process with pid 4242")),
        "the attach failure must reach app:log: {mirrored:?}"
    );
}

#[tokio::test]
async fn a_cli_session_that_ended_before_attaching_is_session_exited() {
    let harness = Harness::new();
    let started = harness.start(COMPLETED).await;

    let error = harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect_err("the process exited before a prompt appeared");

    assert_eq!(error.code, ErrorCode::SessionExited);
    assert!(!error.message.is_empty());
}

#[tokio::test]
async fn cli_banner_lines_are_retained_as_meta_and_never_count_as_events() {
    let harness = Harness::new();
    let started = harness.start("banner").await;
    let finished = finished(&harness, &started.session_id).await;

    assert_eq!(finished.exit_reason, Some(ExitReason::Completed));

    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("history");

    let banner: Vec<&super::SessionLogEntry> = logs
        .iter()
        .filter(|entry| entry.message == "____" || entry.message.starts_with("Connected to "))
        .collect();
    assert_eq!(banner.len(), 2, "{:?}", messages(&logs));
    assert!(
        banner.iter().all(|entry| entry.meta),
        "CLI chrome must be tagged meta"
    );
    assert!(banner
        .iter()
        .all(|entry| entry.event_type.as_deref() == Some("meta")));

    let output = logs
        .iter()
        .find(|entry| entry.message == "hello from the script")
        .expect("the script line is retained");
    assert!(!output.meta, "a script line is never chrome");
    assert_eq!(output.event_type, None);

    assert!(
        finished.last_event_at.is_some(),
        "a real line updates lastEventAt; banner lines do not"
    );
}

#[tokio::test]
async fn an_rpc_call_reaches_the_bridge_runner_and_returns_its_value() {
    let harness = Harness::bridge();
    let started = harness.start_with(Harness::package_request("block")).await;

    harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("the stub attaches");

    let called = harness
        .frida
        .call_rpc(
            &started.session_id,
            "ping",
            vec![json!(1), json!("two")],
            Duration::from_secs(20),
        )
        .await
        .expect("the export answers");

    assert_eq!(
        called["method"],
        json!("ping"),
        "the structured answer must survive the protocol round trip"
    );
}

#[tokio::test]
async fn eval_in_session_returns_the_runners_value() {
    let harness = Harness::bridge();
    let started = harness.start_with(Harness::package_request("block")).await;

    harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("the stub attaches");

    let evaluated = harness
        .frida
        .eval_in_session(&started.session_id, "Process.id", Duration::from_secs(20))
        .await
        .expect("the eval answers");

    assert_eq!(evaluated, json!(42));
}

#[tokio::test]
async fn list_rpc_exports_names_the_script_exports() {
    let harness = Harness::bridge();
    let started = harness.start_with(Harness::package_request("block")).await;

    harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("the stub attaches");

    let exports = harness
        .frida
        .list_rpc_exports(&started.session_id, Duration::from_secs(20))
        .await
        .expect("the export list is readable");

    assert_eq!(exports, ["ping", "echo_name"]);
}

#[tokio::test]
async fn rpc_refuses_a_cli_session_and_explains_the_fallback() {
    let harness = Harness::new();
    let started = harness.start("block").await;

    for error in [
        harness
            .frida
            .call_rpc(
                &started.session_id,
                "ping",
                Vec::new(),
                Duration::from_secs(5),
            )
            .await
            .expect_err("the CLI runner has no RPC surface"),
        harness
            .frida
            .eval_in_session(&started.session_id, "1 + 1", Duration::from_secs(5))
            .await
            .expect_err("the CLI runner cannot evaluate"),
        harness
            .frida
            .list_rpc_exports(&started.session_id, Duration::from_secs(5))
            .await
            .expect_err("the CLI runner has no exports"),
    ] {
        assert_eq!(error.code, ErrorCode::Internal);
        let detail = error.detail.unwrap_or_default();
        assert!(
            detail.contains("bridge") && detail.contains("Python"),
            "the error must explain which runner is active and why: {detail}"
        );
    }

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn an_rpc_call_after_the_session_ended_is_session_exited() {
    let harness = Harness::bridge();
    let started = harness.start_with(Harness::package_request("block")).await;

    harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("the stub attaches");
    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");

    let error = harness
        .frida
        .call_rpc(
            &started.session_id,
            "ping",
            Vec::new(),
            Duration::from_secs(5),
        )
        .await
        .expect_err("a stopped session cannot answer");

    assert_eq!(error.code, ErrorCode::SessionExited);
}

#[tokio::test]
async fn a_restart_override_replaces_the_script_and_merges_values() {
    let harness = Harness::new();

    let mut request = Harness::request("block");
    request.script_source = TWO_PARAMS.to_owned();
    request.values = ParamValues::from([
        ("pkg".to_owned(), json!("com.example.app")),
        ("needle".to_owned(), json!("first")),
    ]);
    let first = harness.start_with(request).await;

    let second = harness
        .frida
        .restart_with_overrides(
            &first.session_id,
            super::RestartOverrides {
                script_name: Some("override.js".to_owned()),
                script_id: Some("script-7".to_owned()),
                values: Some(ParamValues::from([("needle".to_owned(), json!("second"))])),
                merge_values: true,
                extra_args: Some(vec!["--runtime=v8".to_owned()]),
                env: Some([("FRIDA_GUI_EXTRA".to_owned(), "1".to_owned())].into()),
                ..super::RestartOverrides::default()
            },
        )
        .await
        .expect("the session restarts with the override");

    assert_ne!(second.session_id, first.session_id);
    assert_eq!(second.script_name, "override.js");
    assert_eq!(second.script_id.as_deref(), Some("script-7"));
    assert_eq!(
        second.values,
        ParamValues::from([
            ("pkg".to_owned(), json!("com.example.app")),
            ("needle".to_owned(), json!("second")),
        ]),
        "merge keeps the value the override did not name"
    );

    assert_eq!(
        harness.info(&first.session_id).exit_reason,
        Some(ExitReason::Stopped),
        "the original session is torn down first"
    );

    let scripts = harness.hook_scripts();
    assert_eq!(scripts.len(), 1, "only the new session's script remains");
    let written = std::fs::read_to_string(&scripts[0]).expect("the script is readable");
    assert!(
        written.contains("attach(\"com.example.app\", \"second\")"),
        "the merged values must be rendered before the CLI sees the script: {written}"
    );

    harness
        .frida
        .stop(&second.session_id)
        .await
        .expect("the replacement stops");
}

#[tokio::test]
async fn active_for_target_finds_only_the_live_sessions_of_that_target() {
    let harness = Harness::new();
    let started = harness.start("block").await;

    let by_target = harness.frida.active_for_target("block", "4242", None);
    assert_eq!(by_target.len(), 1);
    assert_eq!(by_target[0].session_id, started.session_id);

    let by_pid = harness.frida.active_for_target("block", "", Some(4242));
    assert_eq!(by_pid.len(), 1, "a pid alone identifies the target");

    assert!(harness
        .frida
        .active_for_target("another-device", "4242", None)
        .is_empty());
    assert!(harness
        .frida
        .active_for_target("block", "9999", Some(1))
        .is_empty());

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");

    assert!(
        harness
            .frida
            .active_for_target("block", "4242", None)
            .is_empty(),
        "a stopped session is not active"
    );
}

#[tokio::test]
async fn crash_evidence_can_be_attached_and_read_back() {
    let harness = Harness::new();
    let started = harness.start("block").await;

    assert!(harness.frida.get(&started.session_id).is_some());
    assert!(
        harness.frida.get(&SessionId::from("s-missing")).is_none(),
        "an unknown id is None, not an error"
    );

    let evidence = json!({"summary": "SIGSEGV in libc.so", "report": "..."});
    harness
        .frida
        .attach_crash_evidence(&started.session_id, evidence.clone());

    let info = harness
        .frida
        .get(&started.session_id)
        .expect("the session is known");
    assert_eq!(info.crash_evidence, Some(evidence));
    assert!(
        harness
            .updated_events(&started.session_id)
            .iter()
            .any(|body| body["crashEvidence"]["summary"] == json!("SIGSEGV in libc.so")),
        "attaching evidence publishes the session again"
    );

    // An unknown id is a no-op: losing evidence for a session that was already
    // pruned must not fail the caller that collected it.
    harness
        .frida
        .attach_crash_evidence(&SessionId::from("s-missing"), json!({"summary": "x"}));

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn the_bridge_removes_every_materialised_file_when_the_session_ends() {
    let harness = Harness::bridge();
    let started = harness.start_with(Harness::package_request("block")).await;

    let files = |harness: &Harness| -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(harness.process_dir()) else {
            return Vec::new();
        };

        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| matches!(extension, "js" | "py" | "json"))
            })
            .collect();
        paths.sort();

        paths
    };

    let during = files(&harness);
    assert_eq!(
        during.len(),
        3,
        "a bridge session materialises the hook, the runner, and its config: {during:?}"
    );
    assert!(during
        .iter()
        .any(|path| path.extension() == Some("py".as_ref())));
    assert!(during
        .iter()
        .any(|path| path.extension() == Some("json".as_ref())));

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");

    assert!(
        files(&harness).is_empty(),
        "every file of a bridge session is removed with it"
    );
}

#[tokio::test]
async fn every_session_process_gets_a_utf8_python_environment() {
    let harness = Harness::new();
    let started = harness.start("env").await;
    finished(&harness, &started.session_id).await;

    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("the history is retained");
    let lines = messages(&logs);

    assert!(
        lines.contains(&"enc=utf-8"),
        "a Windows console defaults to cp936, so the runner must be told UTF-8: {lines:?}"
    );
    assert!(
        lines.contains(&"utf8=1"),
        "PYTHONUTF8 covers the interpreters that ignore PYTHONIOENCODING: {lines:?}"
    );
}

#[tokio::test]
async fn a_caller_environment_override_is_applied_on_top_of_the_utf8_baseline() {
    let harness = Harness::new();

    let mut request = Harness::request("env");
    request.env = [("PYTHONIOENCODING".to_owned(), "cp936".to_owned())].into();

    let started = harness.start_with(request).await;
    finished(&harness, &started.session_id).await;

    let logs = harness
        .frida
        .logs(&started.session_id, None)
        .expect("the history is retained");
    let lines = messages(&logs);

    assert!(
        lines.contains(&"enc=cp936"),
        "a deliberate override must reach the child, not be lost under the baseline: {lines:?}"
    );
    assert!(
        lines.contains(&"utf8=1"),
        "an override of one variable must not drop the other: {lines:?}"
    );
}

#[tokio::test]
async fn a_cli_session_that_fails_without_attaching_reports_the_stderr_cause() {
    let harness = Harness::new();
    let started = harness.start(FAILED).await;

    let error = harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect_err("the CLI exited 7 before attaching");

    assert_eq!(error.code, ErrorCode::TargetNotFound);
    assert!(
        error
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("helper boom")),
        "the last stderr line is the cause a user needs: {:?}",
        error.detail
    );
}

#[tokio::test]
async fn waiting_on_an_unknown_session_is_session_not_found() {
    let harness = Harness::new();

    let error = harness
        .frida
        .wait_ready(&SessionId::from("s-nope"), Duration::from_secs(1))
        .await
        .expect_err("the id is unknown");

    assert_eq!(error.code, ErrorCode::SessionNotFound);
}

#[tokio::test]
async fn a_cli_only_flag_falls_back_to_the_cli_runner() {
    let harness = Harness::bridge();

    let mut request = Harness::package_request("block");
    request.extra_args = vec!["--eternalize".to_owned()];

    let started = harness.start_with(request).await;

    assert_eq!(
        started.runner.as_deref(),
        Some("cli"),
        "a flag only the CLI understands must not be silently dropped"
    );

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn a_runtime_flag_is_written_into_the_bridge_config() {
    let harness = Harness::bridge();

    let mut request = Harness::package_request("block");
    request.extra_args = vec!["--runtime=v8".to_owned()];

    let started = harness.start_with(request).await;
    assert_eq!(started.runner.as_deref(), Some("bridge"));

    let mut configs: Vec<PathBuf> = std::fs::read_dir(harness.process_dir())
        .expect("the process directory exists")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    configs.sort();
    assert_eq!(configs.len(), 1, "{configs:?}");

    let config: Value = serde_json::from_str(
        &std::fs::read_to_string(&configs[0]).expect("the config is readable"),
    )
    .expect("the config is JSON");
    assert_eq!(config["runtime"], json!("v8"));
    assert_eq!(config["targetKind"], json!("package"));
    assert_eq!(config["target"], json!("com.example.app"));
    assert_eq!(config["mode"], json!("attach"));
    assert_eq!(config["serial"], json!("block"));
    assert!(config["scriptPath"]
        .as_str()
        .is_some_and(|path| path.ends_with(".js")));

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

/// A runner that emits one structured frame of each shape and then waits for its
/// stdin to close, so a test can observe the frames without racing the exit.
#[cfg(windows)]
const BRIDGE_STRUCTURED: &str = r#"@echo off
if "%~1"=="-c" exit /b 0
echo __FG_EVENT__:{"type":"ready","pid":4242,"exports":["ping"]}
echo __FG_EVENT__:{"type":"send","payload":{"k":1},"dataBase64":"AAEC","dataBytes":3,"dataTruncated":false}
echo __FG_EVENT__:{"type":"error","description":"boom","fileName":"hook.js","lineNumber":12}
:wait
set "line="
set /p line=
if defined line goto wait
exit /b 0
"#;

#[cfg(unix)]
const BRIDGE_STRUCTURED: &str = r#"#!/bin/sh
if [ "$1" = "-c" ]; then exit 0; fi
emit() { printf '%s\n' "$1"; }
emit '__FG_EVENT__:{"type":"ready","pid":4242,"exports":["ping"]}'
emit '__FG_EVENT__:{"type":"send","payload":{"k":1},"dataBase64":"AAEC","dataBytes":3,"dataTruncated":false}'
emit '__FG_EVENT__:{"type":"error","description":"boom","fileName":"hook.js","lineNumber":12}'
while IFS= read -r line; do :; done
exit 0
"#;

/// A directory the engine may write a log file into.
fn log_dir(harness: &Harness) -> PathBuf {
    harness.platform.dirs().config.join("typed-logs")
}

#[tokio::test]
async fn a_log_file_keeps_every_line_the_ring_is_too_small_to_retain() {
    let harness = Harness::with_limits(Limits {
        max_log_entries: 2,
        ..Limits::default()
    });
    let dir = log_dir(&harness);
    let mut request = Harness::request("many");
    // A directory, not a file name: the engine owns the name that carries the id.
    request.log_file = Some(dir.clone());
    request.max_log_file_bytes = 4 * 1024 * 1024;

    let started = harness.start_with(request).await;
    let path = PathBuf::from(
        started
            .log_file_path
            .clone()
            .expect("the DTO names the file it writes"),
    );
    assert_eq!(path.parent(), Some(dir.as_path()));
    assert!(path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with(".log")));

    let finished = harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");

    let text = std::fs::read_to_string(&path).expect("the log file exists");
    assert_eq!(
        text.lines()
            .filter(|line| line.starts_with("[") && line.contains("] [info] [stdout] line-"))
            .count(),
        5,
        "all five lines are on disk: {text}"
    );
    assert!(
        harness
            .frida
            .logs(&started.session_id, None)
            .expect("history")
            .len()
            <= 2,
        "the ring stays bounded, which is why the file exists"
    );
    assert_eq!(
        finished.state,
        SessionState::Exited,
        "a log file never changes the session's verdict"
    );

    // The complete file is what an export copies, not the bounded ring.
    let destination = harness.platform.dirs().config.join("exported.log");
    let outcome = harness
        .frida
        .export_logs(&started.session_id, &destination)
        .expect("the export succeeds");
    assert_eq!(outcome.path, destination.to_string_lossy());
    assert_eq!(outcome.lines, text.lines().count());
    assert_eq!(outcome.bytes, text.len() as u64);
    assert_eq!(
        std::fs::read_to_string(&destination).expect("the export is readable"),
        text
    );
}

#[tokio::test]
async fn a_log_file_cap_writes_one_footer_and_never_fails_the_session() {
    let harness = Harness::new();
    let dir = log_dir(&harness);
    let mut request = Harness::request(COMPLETED);
    request.log_file = Some(dir);
    // One byte: the very first line cannot fit, so the footer is the whole file.
    request.max_log_file_bytes = 1;

    let started = harness.start_with(request).await;
    let path = PathBuf::from(started.log_file_path.clone().expect("a log file"));

    let finished = harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("a capped log file must not fail the session");

    let text = std::fs::read_to_string(&path).expect("the log file exists");
    assert!(text.ends_with("[log file cap reached]\n"), "{text}");
    assert_eq!(
        text.matches("[log file cap reached]").count(),
        1,
        "the footer is written exactly once"
    );
    assert_ne!(
        finished.state,
        SessionState::Failed,
        "a full log file is a degraded feature, not a failed session"
    );
    let log_file_warnings: Vec<Value> = harness
        .sink()
        .events()
        .into_iter()
        .filter(|event| event.name() == EventName::AppLog)
        .map(|event| event.into_body())
        .filter(|body| {
            body["message"]
                .as_str()
                .is_some_and(|message| message.contains("log file"))
        })
        .collect();
    assert!(
        log_file_warnings.is_empty(),
        "a capped file is expected, not a warning: {log_file_warnings:?}"
    );
}

#[tokio::test]
async fn exporting_a_session_with_no_log_file_writes_the_retained_ring() {
    let harness = Harness::new();
    let started = harness.start("many").await;
    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");

    let destination = harness.platform.dirs().config.join("ring-export.log");
    let outcome = harness
        .frida
        .export_logs(&started.session_id, &destination)
        .expect("the ring exports");

    let retained = harness
        .frida
        .logs(&started.session_id, None)
        .expect("history");
    assert_eq!(outcome.lines, retained.len());
    let text = std::fs::read_to_string(&destination).expect("the export is readable");
    assert_eq!(text.lines().count(), retained.len());
    assert!(text.contains("] [info] [stdout] line-1"), "{text}");
    assert_eq!(outcome.bytes, text.len() as u64);

    // Exporting onto the file that is already the source reports its stats
    // instead of copying it over itself.
    let again = harness
        .frida
        .export_logs(&started.session_id, &destination)
        .expect("a self-export succeeds");
    assert_eq!(again.lines, outcome.lines);
    assert_eq!(again.bytes, outcome.bytes);
}

#[tokio::test]
async fn an_export_refuses_a_blank_destination_and_an_unknown_session() {
    let harness = Harness::new();
    let started = harness.start(COMPLETED).await;

    let error = harness
        .frida
        .export_logs(&started.session_id, PathBuf::new().as_path())
        .expect_err("a blank destination names nothing");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let error = harness
        .frida
        .export_logs(
            &SessionId::from("s-missing"),
            &harness.platform.dirs().config,
        )
        .expect_err("an unknown session has nothing to export");
    assert_eq!(error.code, ErrorCode::SessionNotFound);

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn a_structured_frame_carries_its_payload_base64_and_line_onto_the_event() {
    let harness = Harness::bridge_with(BRIDGE_STRUCTURED);
    let started = harness.start_with(Harness::package_request("block")).await;
    harness
        .frida
        .wait_ready(&started.session_id, Duration::from_secs(20))
        .await
        .expect("the stub runner attaches");

    let events = harness
        .eventually(|| {
            let events = harness.log_events(&started.session_id);
            events
                .iter()
                .any(|body| body["eventType"] == json!("error"))
                .then_some(events)
        })
        .await;
    let send = events
        .iter()
        .find(|body| body["eventType"] == json!("send"))
        .unwrap_or_else(|| panic!("no send event in {events:?}"));
    assert_eq!(send["dataBase64"], json!("AAEC"));
    assert_eq!(send["stream"], json!("stdout"));
    assert!(send["message"]
        .as_str()
        .is_some_and(|message| message.contains("\"k\":1")));

    let error = events
        .iter()
        .find(|body| body["eventType"] == json!("error"))
        .unwrap_or_else(|| panic!("no error event in {events:?}"));
    assert_eq!(error["lineNumber"], json!(12));
    assert!(error["message"]
        .as_str()
        .is_some_and(|message| message.contains("(hook.js:12)")));

    let retained = harness
        .eventually(|| {
            let entries = harness.entries_of(&started.session_id, "error");
            (!entries.is_empty()).then_some(entries)
        })
        .await;
    assert_eq!(retained.len(), 1);
    assert_eq!(
        retained[0].line_number,
        Some(12),
        "the retained entry carries the line too, so history matches the event"
    );

    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");
}

#[tokio::test]
async fn an_export_with_no_destination_is_named_from_the_target_and_the_id() {
    let harness = Harness::new();
    let started = harness.start(COMPLETED).await;
    harness
        .frida
        .stop(&started.session_id)
        .await
        .expect("the session stops");

    let dir = harness.platform.dirs().config.join("default-export");
    let outcome = harness
        .frida
        .export_logs_or_default(&started.session_id, None, &dir)
        .expect("a default destination is generated");

    let path = PathBuf::from(&outcome.path);
    assert_eq!(path.parent(), Some(dir.as_path()));
    let name = path
        .file_name()
        .expect("the file has a name")
        .to_string_lossy()
        .into_owned();
    assert!(
        name.starts_with("4242_"),
        "the target names the file: {name}"
    );
    assert!(
        name.ends_with(&format!("_{}.log", started.session_id.as_str())),
        "the session id makes two runs distinguishable: {name}"
    );
    assert!(path.is_file());

    let error = harness
        .frida
        .export_logs_or_default(&SessionId::from("s-missing"), None, &dir)
        .expect_err("an unknown session cannot be named");
    assert_eq!(error.code, ErrorCode::SessionNotFound);
}
