//! The MCP surface under test: the JSON-RPC contract, the loopback transport,
//! and the guards between them.
//!
//! Every test in this module talks to a real socket on `127.0.0.1:0`, so the
//! ephemeral port cannot collide with a running workbench or with a parallel
//! test. The wiring below is the core half of `AppState` — no Tauri, no window —
//! which is the point of putting this module beneath `state.rs`.

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::protocol::{self, PARSE_ERROR};
use super::tools as tool_registry;
use super::{McpConfig, McpDeps, McpServer, SaveSettings, HOST};
use crate::core::adb::test_support::{
    FakeExecutor, Reply, ADB_VERSION, FRIDA_VERSION, SERIAL as DEVICE_SERIAL,
};
use crate::core::adb::{Adb, Timing};
use crate::core::codeshare::{CodeShare, FakeHttpTransport as CodeShareTransport, HttpTransport};
use crate::core::diagnostics::{Diagnostics, LogBuffer};
use crate::core::frida::Frida;
use crate::core::operations::Operations;
use crate::core::preflight::Preflight;
use crate::core::storage::{Settings, Storage};
use crate::core::toolchain::{Toolchain, ToolchainConfig};
use crate::events::{EventSink, RecordingEventSink};
use crate::platform::fake::{FakePlatform, ProbeResponse};
use crate::platform::Platform;

/// The bearer token the authenticated fixtures use.
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// A script with a `@frida-gui` block, so a save also proves schema parsing.
const SCRIPT: &str = "/* @frida-gui\n\
{\"name\":\"Probe\",\"description\":\"Print one package name.\",\"parameters\":[{\"name\":\"pkg\",\"type\":\"string\",\"required\":true}]}\n\
*/\n\
Java.perform(function () { console.log({{pkg}}); });";

/// The structured runner a bridge-mode fixture pairs with its interpreter.
///
/// It answers the protocol the embedded `bridge.py` speaks — a ready frame, one
/// `send`, one error log, and one `rpc_result` per stdin command — so the MCP
/// tools are exercised end to end without Frida, a device, or Python.
#[cfg(windows)]
const BRIDGE_STUB: &str = r#"@echo off
setlocal enabledelayedexpansion
if "%~1"=="-c" exit /b 0
echo __FG_EVENT__:{"type":"ready","pid":4242,"exports":["ping","echo_name"]}
echo __FG_EVENT__:{"type":"send","payload":{"text":"已注入","n":1}}
set /a n=0
:read
set "line="
set /p line=
if not defined line goto done
set /a n+=1
if not "!line:eval=!"=="!line!" (
  echo __FG_EVENT__:{"type":"rpc_result","id":"r!n!","ok":true,"result":42}
  goto read
)
if not "!line:list_exports=!"=="!line!" (
  echo __FG_EVENT__:{"type":"rpc_result","id":"r!n!","ok":true,"result":["ping","echo_name"]}
  goto read
)
if not "!line:stop=!"=="!line!" goto done
echo __FG_EVENT__:{"type":"rpc_result","id":"r!n!","ok":true,"result":{"method":"ping"}}
goto read
:done
exit /b 0
"#;

#[cfg(unix)]
const BRIDGE_STUB: &str = r#"#!/bin/sh
if [ "$1" = "-c" ]; then exit 0; fi
emit() { printf '%s
' "$1"; }
emit '__FG_EVENT__:{"type":"ready","pid":4242,"exports":["ping","echo_name"]}'
emit '__FG_EVENT__:{"type":"send","payload":{"text":"已注入","n":1}}'
n=0
while IFS= read -r line; do
  n=$((n + 1))
  case "$line" in
    *'"cmd":"eval"'*)
      emit "{\"type\":\"rpc_result\",\"id\":\"r$n\",\"ok\":true,\"result\":42}"
      ;;
    *'"cmd":"stop"'*)
      exit 0
      ;;
    *)
      emit "{\"type\":\"rpc_result\",\"id\":\"r$n\",\"ok\":true,\"result\":{\"method\":\"ping\"}}"
      ;;
  esac
done
exit 0
"#;

/// A bridge stub that fails before the script loads.
#[cfg(windows)]
const BRIDGE_ATTACH_FAIL: &str = r#"@echo off
if "%~1"=="-c" exit /b 0
echo __FG_EVENT__:{"type":"attach_error","message":"unable to connect to remote frida-server","detail":"Traceback (most recent call last):"}
exit /b 1
"#;

#[cfg(unix)]
const BRIDGE_ATTACH_FAIL: &str = r#"#!/bin/sh
printf '%s
' '__FG_EVENT__:{"type":"attach_error","message":"unable to connect to remote frida-server","detail":"Traceback (most recent call last):"}'
exit 1
"#;

/// A `frida` CLI transcript: two banner lines the engine tags `meta`, then six
/// script lines covering the filters, the duplicate collapse, and the aggregate.
#[cfg(windows)]
const CLI_STUB: &str = r#"@echo off
if "%~1"=="--version" (
  echo __VERSION__
  exit /b 0
)
if "%~1"=="-V" (
  echo __VERSION__
  exit /b 0
)
echo ____
echo Connected to USB device Pixel 7
echo hello from the script
echo [TAG] first event
echo [TAG] second event
echo kind=boot mode=normal
echo kind=boot mode=fast
echo dup line
echo dup line
echo noise-verbose line
echo env=%MCP_TEST_ENV%
echo argv=%*
echo warn on stderr 1>&2
exit /b 0
"#;

#[cfg(unix)]
const CLI_STUB: &str = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  printf '%s
' "__VERSION__"
  exit 0
fi
printf '%s
' '____'
printf '%s
' 'Connected to USB device Pixel 7'
printf '%s
' 'hello from the script'
printf '%s
' '[TAG] first event'
printf '%s
' '[TAG] second event'
printf '%s
' 'kind=boot mode=normal'
printf '%s
' 'kind=boot mode=fast'
printf '%s
' 'dup line'
printf '%s
' 'dup line'
printf '%s
' 'noise-verbose line'
printf '%s
' "env=${MCP_TEST_ENV:-unset}"
printf '%s
' "argv=$*"
printf '%s
' 'warn on stderr' 1>&2
exit 0
"#;

/// The bridge protocol stub, ready to register on `python3`.
fn bridge_stub() -> &'static str {
    BRIDGE_STUB
}

/// The CLI transcript stub, with `frida --version` answering the pinned version.
fn cli_stub() -> String {
    CLI_STUB.replace("__VERSION__", FRIDA_VERSION)
}

/// A running server plus the fakes behind it.
pub(super) struct Fixture {
    pub(super) server: Arc<McpServer>,
    pub(super) frida: Arc<Frida>,
    pub(super) executor: Arc<FakeExecutor>,
    pub(super) diagnostics: Arc<Diagnostics>,
    pub(super) port: u16,
}

impl Fixture {
    /// A server bound to an ephemeral loopback port.
    pub(super) async fn start(require_auth: bool) -> Self {
        Self::configured(require_auth, |_| {}).await
    }

    /// A server whose interpreter speaks the bridge protocol, so a session can
    /// answer `call_rpc` and `eval_in_session`.
    pub(super) async fn bridged(require_auth: bool) -> Self {
        Self::configured(require_auth, |platform| {
            let _ = platform.write_executable("bin", "python3");
            let _ = platform.set_command_script("python3", bridge_stub());
        })
        .await
    }

    /// A server whose `frida` CLI is the transcript stub.
    pub(super) async fn with_cli(require_auth: bool) -> Self {
        Self::configured(require_auth, |platform| {
            let _ = platform.set_command_script("frida", &cli_stub());
        })
        .await
    }

    /// A server built with `configure` applied to the fake platform last, so a
    /// test can replace a probe or a command stub before anything resolves it.
    pub(super) async fn configured(
        require_auth: bool,
        configure: impl FnOnce(&FakePlatform),
    ) -> Self {
        let platform = Arc::new(FakePlatform::new());
        platform.set_probe("adb", ProbeResponse::Ok(ADB_VERSION.to_owned()));
        platform.set_probe("frida", ProbeResponse::Ok(FRIDA_VERSION.to_owned()));
        let adb = platform.write_executable("bin", "adb");
        let _ = platform.write_executable("bin", "frida");
        platform.set_path([adb.parent().expect("the bin directory")]);
        configure(&platform);

        let emitted = Arc::new(RecordingEventSink::new());
        let sink: Arc<dyn EventSink> = Arc::clone(&emitted) as Arc<dyn EventSink>;
        let logs = Arc::new(LogBuffer::new(Arc::clone(&sink)));
        let dynamic: Arc<dyn Platform> = platform.clone();

        let storage = Arc::new(Storage::open(Arc::clone(&dynamic)).expect("storage opens"));
        let toolchain = Arc::new(
            Toolchain::new(Arc::clone(&dynamic), ToolchainConfig::default())
                .with_sink(Arc::clone(&sink)),
        );
        let executor = Arc::new(FakeExecutor::new());
        let adb = Arc::new(
            Adb::production(Arc::clone(&toolchain), Arc::clone(&sink))
                .with_executor(Arc::clone(&executor) as Arc<dyn crate::core::adb::CommandExecutor>)
                .with_timing(Timing::instant()),
        );
        let frida = Arc::new(Frida::production(Arc::clone(&toolchain), Arc::clone(&sink)));
        let preflight = Arc::new(Preflight::new(Arc::clone(&adb), Arc::clone(&toolchain)));
        let diagnostics = Arc::new(Diagnostics::with_logs(Arc::clone(&dynamic), logs));
        let operations = Arc::new(Operations::new(
            Arc::clone(&adb),
            Arc::clone(&toolchain),
            Arc::clone(&preflight),
            Arc::clone(&diagnostics),
        ));
        let share: Arc<dyn HttpTransport> = Arc::new(CodeShareTransport::new());
        let codeshare = Arc::new(CodeShare::new(
            share,
            storage.trust_store(),
            platform.dirs().cache.join("codeshare"),
        ));

        // Production persists the minted token into settings before the server is
        // built; the fixture does the same so `get_settings` has something to
        // redact and the store matches what the listener enforces.
        let mut stored = storage.settings().get();
        stored.mcp.auth_token = TOKEN.to_owned();
        storage
            .settings()
            .save(&stored)
            .expect("the token is persisted");

        let storage_for_save = Arc::clone(&storage);
        let save_settings: SaveSettings =
            Arc::new(move |settings: &Settings| storage_for_save.settings().save(settings));

        let server = Arc::new(McpServer::new(
            McpDeps {
                storage,
                toolchain,
                adb,
                frida: Arc::clone(&frida),
                preflight,
                operations,
                diagnostics: Arc::clone(&diagnostics),
                codeshare,
                app_version: env!("CARGO_PKG_VERSION").to_owned(),
                frida_target_version: crate::frida_target_version().to_owned(),
                save_settings,
            },
            McpConfig {
                port: 0,
                require_auth: true,
                auth_token: TOKEN.to_owned(),
            },
        ));

        server
            .start(McpConfig {
                port: 0,
                require_auth,
                auth_token: if require_auth {
                    TOKEN.to_owned()
                } else {
                    String::new()
                },
            })
            .await
            .expect("the loopback listener binds");
        let port = server.status().port;

        Self {
            server,
            frida,
            executor,
            diagnostics,
            port,
        }
    }

    /// The token an authenticated fixture accepts.
    fn token(&self) -> Option<&'static str> {
        self.server.status().require_auth.then_some(TOKEN)
    }

    /// The scripted `adb` behind this fixture.
    pub(super) fn executor(&self) -> &FakeExecutor {
        &self.executor
    }

    /// One `tools/call` result envelope.
    pub(super) async fn tool(&self, name: &str, arguments: Value) -> Value {
        let reply = self
            .rpc("tools/call", json!({"name": name, "arguments": arguments}))
            .await;

        reply
    }

    /// One successful tool call's structured payload.
    pub(super) async fn call(&self, name: &str, arguments: Value) -> Value {
        let result = self.tool(name, arguments).await;
        assert_eq!(result["isError"], json!(false), "{name} failed: {result}");
        let payload = result["structuredContent"].clone();
        assert_eq!(
            payload["ok"],
            json!(true),
            "{name} must report ok: {payload}"
        );

        payload
    }

    /// One refused tool call's structured payload.
    pub(super) async fn refuse(&self, name: &str, arguments: Value) -> Value {
        let result = self.tool(name, arguments).await;
        assert_eq!(
            result["isError"],
            json!(true),
            "{name} should refuse: {result}"
        );
        let payload = result["structuredContent"].clone();
        assert_eq!(
            payload["ok"],
            json!(false),
            "{name} failure shape: {payload}"
        );

        payload
    }

    /// One JSON-RPC result, asserting there was no protocol error.
    pub(super) async fn rpc(&self, method: &str, params: Value) -> Value {
        let response = self
            .raw_post(json!({"jsonrpc": "2.0", "id": 7, "method": method, "params": params}))
            .await;
        assert_eq!(response.status, 200, "body: {}", response.body);
        let body: Value = serde_json::from_str(&response.body).expect("a JSON-RPC reply");
        assert!(
            body.get("error").is_none(),
            "{method} failed: {}",
            response.body
        );

        body.get("result").cloned().expect("a result envelope")
    }

    async fn raw_post(&self, payload: Value) -> HttpResponse {
        let token = self.token();
        exchange(self.port, post_request(&payload, token, None)).await
    }
}

/// One response, with the raw head kept for header assertions.
struct HttpResponse {
    head: String,
    status: u16,
    body: String,
}

/// Sends one raw request and reads the whole reply.
///
/// `Connection: close` means the server ends the connection, so reading to EOF is
/// the complete response — no chunked decoder, no keep-alive bookkeeping.
async fn exchange(port: u16, request: Vec<u8>) -> HttpResponse {
    let mut stream = TcpStream::connect((HOST, port))
        .await
        .expect("the listener accepts a loopback connection");
    stream
        .write_all(&request)
        .await
        .expect("the request is sent");
    stream.flush().await.expect("the request is flushed");
    // Half-close, as a `Connection: close` client does: the server reads to EOF
    // instead of waiting for bytes a truncated request will never send.
    stream.shutdown().await.expect("the request is half-closed");

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .expect("the response is read");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or_default();

    HttpResponse {
        head: head.to_owned(),
        status,
        body: body.to_owned(),
    }
}

/// A `POST /mcp` request with an optional bearer token and origin.
fn post_request(payload: &Value, token: Option<&str>, origin: Option<&str>) -> Vec<u8> {
    let body = serde_json::to_string(payload).expect("the payload serialises");
    let mut head = String::from(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nConnection: close\r\n",
    );
    head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    if let Some(token) = token {
        head.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if let Some(origin) = origin {
        head.push_str(&format!("Origin: {origin}\r\n"));
    }
    head.push_str("\r\n");

    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body.as_bytes());

    bytes
}

/// A bodyless request.
fn get_request(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").into_bytes()
}

/// The `structuredContent` of a successful tool call.
fn structured(result: &Value) -> &Value {
    result
        .get("structuredContent")
        .expect("a tool result carries structuredContent")
}

#[tokio::test]
async fn initialize_negotiates_the_version_and_publishes_the_workflow() {
    let fixture = Fixture::start(false).await;

    let result = fixture
        .rpc(
            "initialize",
            json!({"protocolVersion": "2024-11-05", "capabilities": {}}),
        )
        .await;

    assert_eq!(result["protocolVersion"], json!("2024-11-05"));
    assert_eq!(result["capabilities"]["tools"]["listChanged"], json!(false));
    assert_eq!(
        result["capabilities"]["resources"]["listChanged"],
        json!(false)
    );
    assert_eq!(
        result["capabilities"]["prompts"]["listChanged"],
        json!(false)
    );
    assert_eq!(result["serverInfo"]["name"], json!("frida-gui-helper"));
    assert_eq!(
        result["serverInfo"]["version"],
        json!(env!("CARGO_PKG_VERSION"))
    );
    let instructions = result["instructions"]
        .as_str()
        .expect("initialize explains the workflow");
    for step in [
        "get_workbench_status",
        "run_preflight",
        "start_frida_server",
        "inspect_apk_protections",
        "list_processes",
        "save_local_script",
        "start_session",
        "read_session_logs",
        "run_and_collect_logs",
        "call_rpc",
        "eval_in_session",
        "restart_session",
        "collect_crash_evidence",
        "stop_session",
    ] {
        assert!(
            instructions.contains(step),
            "the instructions must name {step}"
        );
    }
    // The cheat-sheet is what makes the envelopes worth documenting: a client
    // must not have to probe a shape.
    for shape in [
        "Response shape cheat-sheet",
        "sessionId",
        "previousSessionId",
        "entries",
        "nextSeq",
        "crashEvidence",
    ] {
        assert!(
            instructions.contains(shape),
            "the instructions must publish {shape}"
        );
    }

    // A client that offers nothing new gets the current version, not an error.
    let latest = fixture
        .rpc("initialize", json!({"protocolVersion": "1999-01-01"}))
        .await;
    assert_eq!(
        latest["protocolVersion"],
        json!(protocol::PROTOCOL_VERSION),
        "an unknown version falls back to the newest one this server speaks"
    );
}

#[tokio::test]
async fn ping_answers_with_an_empty_result_and_notifications_are_accepted() {
    let fixture = Fixture::start(false).await;

    assert_eq!(fixture.rpc("ping", json!({})).await, json!({}));

    // A notification carries no id, so the transport answers 202 with no body.
    let accepted = fixture
        .raw_post(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;
    assert_eq!(accepted.status, 202);
    assert!(accepted.body.is_empty(), "a notification has no reply");
}

#[tokio::test]
async fn tools_list_publishes_all_thirty_two_tools_with_usable_schemas() {
    let fixture = Fixture::start(false).await;

    let result = fixture.rpc("tools/list", json!({})).await;
    let tools = result["tools"]
        .as_array()
        .expect("tools/list publishes an array");

    let names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().expect("every tool is named"))
        .collect();
    assert_eq!(
        names,
        [
            "get_workbench_status",
            "get_settings",
            "update_settings",
            "get_toolchain_snapshot",
            "list_devices",
            "list_processes",
            "list_apps",
            "get_server_status",
            "start_frida_server",
            "stop_frida_server",
            "run_preflight",
            "repair_preflight",
            "run_diagnostic_operation",
            "read_app_logs",
            "collect_crash_evidence",
            "inspect_apk_protections",
            "list_local_scripts",
            "get_local_script",
            "save_local_script",
            "delete_local_script",
            "list_hub_templates",
            "parse_script_params",
            "start_session",
            "run_and_collect_logs",
            "list_sessions",
            "read_session_logs",
            "stop_session",
            "restart_session",
            "call_rpc",
            "eval_in_session",
            "list_profiles",
            "save_profile",
        ]
    );

    for tool in tools {
        let name = tool["name"].as_str().unwrap_or_default();
        let description = tool["description"].as_str().unwrap_or_default();
        assert!(
            description.len() > 30,
            "{name} needs a description an agent can act on"
        );

        let schema = &tool["inputSchema"];
        assert_eq!(schema["type"], json!("object"), "{name} schema type");
        let properties = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("{name} must declare its properties"));
        for required in schema["required"].as_array().cloned().unwrap_or_default() {
            let key = required.as_str().unwrap_or_default();
            assert!(
                properties.contains_key(key),
                "{name} requires {key} but does not declare it"
            );
        }
    }

    assert_eq!(names.len(), 32);
    assert_eq!(names.len(), tool_registry::count());
    assert_eq!(
        tool_registry::count(),
        fixture.server.status().tool_count,
        "the status panel reports the catalog size"
    );
}

#[tokio::test]
async fn resources_list_and_read_answer_from_the_workbench_state() {
    let fixture = Fixture::start(false).await;

    let listed = fixture.rpc("resources/list", json!({})).await;
    let uris: Vec<&str> = listed["resources"]
        .as_array()
        .expect("resources/list publishes an array")
        .iter()
        .map(|resource| resource["uri"].as_str().expect("every resource is named"))
        .collect();
    assert_eq!(
        uris,
        [
            "frida://workbench/status",
            "frida://scripts/local",
            "frida://scripts/hub",
            "frida://sessions",
        ]
    );

    let status = fixture
        .rpc("resources/read", json!({"uri": "frida://workbench/status"}))
        .await;
    let text = status["contents"][0]["text"]
        .as_str()
        .expect("a resource read returns text");
    let decoded: Value = serde_json::from_str(text).expect("the resource body is JSON");
    assert_eq!(decoded["app"]["version"], json!(env!("CARGO_PKG_VERSION")));

    let hub = fixture
        .rpc("resources/read", json!({"uri": "frida://scripts/hub"}))
        .await;
    let hub: Value = serde_json::from_str(
        hub["contents"][0]["text"]
            .as_str()
            .expect("the hub resource is text"),
    )
    .expect("the hub resource is JSON");
    assert!(
        hub["count"].as_u64().unwrap_or_default() > 0,
        "the curated catalog is never empty"
    );

    let unknown = fixture
        .raw_post(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": {"uri": "frida://nope"},
        }))
        .await;
    let body: Value = serde_json::from_str(&unknown.body).expect("an error envelope");
    assert_eq!(
        body["error"]["code"].as_i64(),
        Some(protocol::INVALID_PARAMS)
    );
}

#[tokio::test]
async fn prompts_list_and_get_render_a_workflow() {
    let fixture = Fixture::start(false).await;

    let listed = fixture.rpc("prompts/list", json!({})).await;
    let names: Vec<&str> = listed["prompts"]
        .as_array()
        .expect("prompts/list publishes an array")
        .iter()
        .map(|prompt| prompt["name"].as_str().expect("every prompt is named"))
        .collect();
    assert_eq!(names, ["frida_setup_and_verify", "frida_hook_and_observe"]);

    let prompt = fixture
        .rpc(
            "prompts/get",
            json!({"name": "frida_setup_and_verify", "arguments": {"serial": DEVICE_SERIAL}}),
        )
        .await;
    let text = prompt["messages"][0]["content"]["text"]
        .as_str()
        .expect("a prompt renders text");
    assert!(text.contains(DEVICE_SERIAL), "{text}");
    assert!(text.contains("run_preflight"), "{text}");

    let missing = fixture
        .raw_post(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "prompts/get",
            "params": {"name": "frida_hook_and_observe", "arguments": {"serial": DEVICE_SERIAL}},
        }))
        .await;
    let body: Value = serde_json::from_str(&missing.body).expect("an error envelope");
    assert_eq!(
        body["error"]["code"].as_i64(),
        Some(protocol::INVALID_PARAMS),
        "a prompt with a missing argument must say so"
    );
}

#[tokio::test]
async fn health_is_public_and_names_the_protocol() {
    let fixture = Fixture::start(true).await;

    let response = exchange(fixture.port, get_request("/health")).await;

    assert_eq!(response.status, 200, "health must not require the token");
    let body: Value = serde_json::from_str(&response.body).expect("health is JSON");
    assert_eq!(body["ok"], json!(true));
    assert_eq!(body["name"], json!("frida-gui-helper"));
    assert_eq!(body["protocol"], json!("mcp"));
    assert_eq!(body["version"], json!(env!("CARGO_PKG_VERSION")));
}

#[tokio::test]
async fn a_post_without_the_bearer_token_is_unauthorized() {
    let fixture = Fixture::start(true).await;
    let payload = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});

    let response = exchange(fixture.port, post_request(&payload, None, None)).await;
    assert_eq!(response.status, 401, "body: {}", response.body);
    assert!(
        response.head.contains("WWW-Authenticate: Bearer"),
        "{}",
        response.head
    );

    let wrong = exchange(
        fixture.port,
        post_request(&payload, Some("not-the-token"), None),
    )
    .await;
    assert_eq!(wrong.status, 401, "a wrong token is not a pass");
}

#[tokio::test]
async fn a_foreign_origin_is_forbidden_even_with_the_right_token() {
    let fixture = Fixture::start(true).await;
    let payload = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});

    let response = exchange(
        fixture.port,
        post_request(&payload, Some(TOKEN), Some("https://evil.example")),
    )
    .await;

    assert_eq!(
        response.status, 403,
        "DNS rebinding must be refused: {}",
        response.body
    );

    let questionable = exchange(
        fixture.port,
        post_request(&payload, Some(TOKEN), Some("http://localhost.evil.example")),
    )
    .await;
    assert_eq!(
        questionable.status, 403,
        "a hostname that only starts with localhost is not loopback"
    );

    let allowed = exchange(
        fixture.port,
        post_request(&payload, Some(TOKEN), Some("tauri://localhost")),
    )
    .await;
    assert_eq!(allowed.status, 200, "the workbench's own origin is allowed");
}

#[tokio::test]
async fn authorized_calls_drive_the_workbench_end_to_end() {
    let fixture = Fixture::start(true).await;

    let status = fixture.tool("get_workbench_status", json!({})).await;
    assert_eq!(status["isError"], json!(false));
    let status = structured(&status);
    assert_eq!(status["app"]["version"], json!(env!("CARGO_PKG_VERSION")));
    assert_eq!(
        status["app"]["fridaTargetVersion"],
        json!(crate::frida_target_version())
    );
    assert_eq!(status["mcp"]["running"], json!(true));
    assert_eq!(status["mcp"]["toolCount"], json!(32));

    // Settings: the bearer token must never come back through a tool.
    let settings = fixture.tool("get_settings", json!({})).await;
    let settings = structured(&settings);
    assert_eq!(
        settings["mcp"]["authToken"],
        json!(tool_registry::REDACTED_TOKEN),
        "the token is redacted in every tool response"
    );
    assert_eq!(settings["mcp"]["port"], json!(27045));

    // Script library: save, read back, list, delete.
    let saved = fixture
        .tool(
            "save_local_script",
            json!({"name": "Probe", "source": SCRIPT, "tags": ["probe"], "favorite": true}),
        )
        .await;
    assert_eq!(saved["isError"], json!(false), "{}", saved);
    let saved = structured(&saved);
    let id = saved["script"]["id"]
        .as_str()
        .expect("a saved script has an id")
        .to_owned();
    assert_eq!(saved["script"]["name"], json!("Probe"));
    assert_eq!(
        saved["schema"]["parameters"][0]["name"],
        json!("pkg"),
        "the @frida-gui block travels with the record"
    );

    let read = fixture.tool("get_local_script", json!({"id": id})).await;
    let read = structured(&read);
    assert_eq!(read["script"]["source"], json!(SCRIPT));
    assert_eq!(read["schema"]["parameters"][0]["name"], json!("pkg"));

    let listed = fixture.tool("list_local_scripts", json!({})).await;
    let listed = structured(&listed);
    assert_eq!(listed["count"], json!(1));
    assert_eq!(
        listed["scripts"][0]["source"],
        json!(format!("[{} bytes]", SCRIPT.len())),
        "a listing does not carry source unless asked"
    );

    let with_source = fixture
        .tool(
            "list_local_scripts",
            json!({"includeSource": true, "tag": "probe"}),
        )
        .await;
    assert_eq!(
        structured(&with_source)["scripts"][0]["source"],
        json!(SCRIPT)
    );

    let parsed = fixture
        .tool("parse_script_params", json!({"source": SCRIPT}))
        .await;
    assert_eq!(
        structured(&parsed)["schema"]["parameters"][0]["name"],
        json!("pkg")
    );

    let hub = fixture
        .tool("list_hub_templates", json!({"category": "Java"}))
        .await;
    let hub = structured(&hub);
    assert!(
        hub["count"].as_u64().unwrap_or_default() > 0,
        "the Java category is not empty"
    );
    assert!(
        hub["templates"][0].get("source").is_none(),
        "a listing omits source unless asked"
    );
    assert!(hub["templates"]
        .as_array()
        .expect("templates is an array")
        .iter()
        .all(|template| template["category"] == json!("Java")));

    let deleted = fixture.tool("delete_local_script", json!({"id": id})).await;
    assert_eq!(deleted["isError"], json!(false));
    let after = fixture.tool("list_local_scripts", json!({})).await;
    assert_eq!(structured(&after)["count"], json!(0));

    // The call counters the status reports are real.
    // The counters are recorded as a call returns, so the payload reports the
    // call before it; asking twice is what makes the second answer settle.
    let latest = fixture.tool("get_workbench_status", json!({})).await;
    let latest = fixture.tool("get_workbench_status", latest).await;
    let status = structured(&latest);
    assert!(
        status["mcp"]["totalCalls"].as_u64().unwrap_or_default() > 8,
        "every tool call is counted"
    );
    assert_eq!(status["mcp"]["lastTool"], json!("get_workbench_status"));
}

#[tokio::test]
async fn start_session_refuses_to_inject_when_frida_server_is_not_running() {
    let fixture = Fixture::start(false).await;
    // `pidof` and the ps fallback both report nothing: the server is stopped.
    fixture.executor.reply("pidof", Reply::ok(""));
    fixture.executor.reply("ps -A", Reply::ok(""));

    let refused = fixture
        .tool(
            "start_session",
            json!({
                "serial": DEVICE_SERIAL,
                "mode": "attach",
                "targetKind": "name",
                "target": "com.example.app",
                "scriptSource": "console.log('hi');",
                "checkServerReady": true,
            }),
        )
        .await;

    assert_eq!(refused["isError"], json!(true), "{}", refused);
    assert_eq!(
        refused["structuredContent"]["code"],
        json!("server_not_running"),
        "{}",
        refused
    );
    assert_eq!(
        refused["structuredContent"]["recovery"]["kind"],
        json!("start_server"),
        "the refusal must say what to do next"
    );
    assert!(
        fixture.server.status().last_error.is_some(),
        "a tool failure is recorded for the status panel"
    );
    assert!(
        fixture.frida.list().is_empty(),
        "no session was created: {:?}",
        fixture.frida.list()
    );
}

#[tokio::test]
async fn malformed_body_is_a_parse_error_and_get_on_the_endpoint_is_405() {
    let fixture = Fixture::start(false).await;

    let response = exchange(fixture.port, get_request("/mcp")).await;
    assert_eq!(response.status, 405);
    assert!(
        response.head.contains("Allow: POST, OPTIONS"),
        "{}",
        response.head
    );

    // Declared seven bytes, sent six: the bounded reader must refuse, not hang.
    let truncated = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 7\r\n\r\nnot-js";
    let truncated = exchange(fixture.port, truncated.to_vec()).await;
    assert_eq!(truncated.status, 400, "head: {}", truncated.head);
    assert!(truncated.body.contains("error"), "{}", truncated.body);

    // A complete body that is not JSON is a JSON-RPC parse error.
    let body = "not json at all";
    let mut unparseable = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    unparseable.extend_from_slice(body.as_bytes());
    let unparseable = exchange(fixture.port, unparseable).await;
    assert_eq!(unparseable.status, 200, "{}", unparseable.body);
    let decoded: Value = serde_json::from_str(&unparseable.body).expect("a JSON-RPC error");
    assert_eq!(decoded["error"]["code"].as_i64(), Some(PARSE_ERROR));
    assert_eq!(decoded["id"], Value::Null);

    let missing = exchange(fixture.port, get_request("/nowhere")).await;
    assert_eq!(missing.status, 404);
}

#[tokio::test]
async fn stop_is_idempotent_and_releases_the_port() {
    let fixture = Fixture::start(false).await;
    let port = fixture.port;

    assert!(fixture.server.status().running);
    let first = fixture.server.stop().await;
    assert!(!first.running);
    assert_eq!(first.port, port, "the port in force is still reported");

    assert!(
        TcpStream::connect((HOST, port)).await.is_err(),
        "the listener is gone once stop returns"
    );

    let second = fixture.server.stop().await;
    assert_eq!(second, first, "stopping twice changes nothing");

    // The hook path must not panic on a stopped server either.
    fixture.server.stop_blocking();
    assert!(!fixture.server.status().running);
}

#[tokio::test]
async fn tokens_are_thirty_two_lowercase_hex_characters_and_never_repeat() {
    let first = McpServer::generate_token();
    let second = McpServer::generate_token();

    assert_eq!(first.len(), 32, "{first}");
    assert!(
        first
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "{first}"
    );
    assert_ne!(first, second, "two tokens in one process must differ");
}

mod tools;
