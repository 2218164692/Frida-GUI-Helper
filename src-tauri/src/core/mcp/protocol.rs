//! The MCP JSON-RPC 2.0 dispatcher (ARCHITECTURE §4.13).
//!
//! Two documents define this file: JSON-RPC 2.0 (one request, one optional
//! reply, typed error codes) and MCP's server-side methods for protocol versions
//! `2025-03-26` and `2024-11-05`. Nothing else is invented here — a client sees
//! the same shapes every other MCP server produces, so an agent's tool wiring is
//! portable.
//!
//! The dispatcher is the only place that counts a tool call, because it is the
//! only place that knows a tool was *called* rather than merely listed.

use chrono::{SecondsFormat, Utc};
use serde_json::{json, Value};

use super::resources;
use super::tools::{self, ToolOutcome};
use super::Shared;

/// The protocol version this server speaks when a client offers none.
pub(crate) const PROTOCOL_VERSION: &str = "2025-03-26";

/// Every protocol version the dispatcher negotiates.
pub(crate) const SUPPORTED_VERSIONS: [&str; 2] = ["2025-03-26", "2024-11-05"];

/// The name this server reports in `initialize`.
pub(crate) const SERVER_NAME: &str = "frida-gui-helper";

/// JSON-RPC: the body was not JSON.
pub(crate) const PARSE_ERROR: i64 = -32700;

/// JSON-RPC: the message was not a valid request.
pub(crate) const INVALID_REQUEST: i64 = -32600;

/// JSON-RPC: the method does not exist.
pub(crate) const METHOD_NOT_FOUND: i64 = -32601;

/// JSON-RPC: the parameters do not satisfy the method.
pub(crate) const INVALID_PARAMS: i64 = -32602;

/// What `initialize` tells an agent, in the order the workflow runs.
///
/// The instructions are part of the contract, not decoration: an agent that
/// reads them knows which tool to call first, what every envelope looks like,
/// and which call to reach for on a target that already has a session, instead
/// of guessing from 32 names.
const INSTRUCTIONS: &str = "\
Frida GUI Helper drives Frida on a rooted Android device. Work down this list, \
and stop at the first step that reports a failure.\n\
\n\
Every tool result carries a boolean `ok`: `true` on success, `false` beside \
`code`, `message`, `detail`, and `recovery` on failure, and `isError` mirrors it. \
Branch on `result.ok`, never on the shape of a particular tool.\n\
\n\
Response shape cheat-sheet:\n\
- start_session:        {ok, sessionId, session, warnings?}\n\
- restart_session:      {ok, sessionId, previousSessionId, session, warnings?}\n\
- stop_session:         {ok, sessionId, session}\n\
- run_and_collect_logs: {ok, sessionId, session, entries, returned, matched, \
  truncated, nextSeq, timedOut, waitMs, aggregated?, warnings?, crashEvidence?}\n\
- read_session_logs:    {ok, sessionId, entries, returned, matched, truncated, \
  nextSeq, aggregated?}\n\
- list_sessions:        {ok, sessions, count}\n\
- call_rpc:             {ok, sessionId, method, result}\n\
- eval_in_session:      {ok, sessionId, result}\n\
`entries` is the one log key in both readers: pass `nextSeq` back as `sinceSeq`.\n\
\n\
1. get_workbench_status — the app version, the MCP endpoint, and how many \
scripts, profiles, and sessions exist.\n\
2. get_toolchain_snapshot — `adb` and `frida` must both resolve before anything \
 touches a device.\n\
3. list_devices — pick the `serial` every later call needs.\n\
4. run_preflight (mode/targetKind/target optional) — the seven checks: device, \
root, ABI, CLI, server binary, server, target, plus the advisories. \
repair_preflight fixes one check by id.\n\
5. start_frida_server / stop_frida_server / get_server_status — omitting \
`remotePath` auto-discovers the matching on-device `frida-server*` binary.\n\
6. inspect_apk_protections — before writing a Java hook for a possibly hardened \
app. `safeToHookAppClasses: false` means a packer or dex-protector hides the \
app's classes; follow the returned `hookAdvice` instead of guessing.\n\
7. list_apps / list_processes — choose a target. `package` and `name` targets \
work with spawn and attach; `pid` is attach only.\n\
8. list_hub_templates / list_local_scripts / get_local_script, then \
 save_local_script (or delete_local_script) — the script to inject. Templates and \
 saved scripts report a static `safetyTier` (`safe`, `moderate`, `high-noise`, \
 `invasive`); prefer the lowest tier that answers the question. \
 parse_script_params reads the `@frida-gui` form.\n\
9. start_session — `checkServerReady` (default true) refuses with an actionable \
 error when `frida-server` is not running or is the wrong version; \
 `waitForReadyMs` (default 5000) confirms the attach, and `force` is needed to \
 attach a second agent to a process that already has one.\n\
10. read_session_logs — retained output, long-polled with `waitMs` and \
`minMatches`. `regex`, `excludeRegex`, `includeMeta`, `dedupe`, and `aggregate` \
keep the evidence readable.\n\
11. call_rpc / eval_in_session — ask a live session a new question. Do not start \
a second concurrent session on the same target: the two agents overwrite each \
other's ART Java hooks.\n\
12. restart_session — with `scriptSource`, `values`, or `extraArgs` to re-inject \
an edited script instead of stacking sessions.\n\
13. run_and_collect_logs — start, wait, filter, and optionally stop in one call; \
the shortest path from a script to its evidence.\n\
14. list_sessions (filter by serial / state / target / activeOnly) and \
stop_session when the hook is done.\n\
15. On failure: the answer may already carry redacted `crashEvidence`; otherwise \
call collect_crash_evidence with the serial — the crash buffer, runtime buffer, \
dropbox, and the app's own crash files. read_app_logs reads this application's \
ring (filter by `source`, `sessionId`, `query`), and run_diagnostic_operation \
runs one of eighteen allowlisted shell diagnostics.\n\
16. Profiles: list_profiles (`includeSource`, `serial`, `checkTargetValidity`) \
and save_profile, which validates `variables` against the script's schema \
before writing.\n\
\n\
Settings: get_settings and update_settings. `mcp.authToken` is redacted in every \
response; the token is visible only in the workbench settings panel.";

/// What the HTTP layer must send back for one body.
pub(crate) enum RpcOutcome {
    /// One JSON-RPC response object.
    Reply(Value),
    /// One response per request of a batch.
    Batch(Vec<Value>),
    /// Nothing to send: every message was a notification.
    Accepted,
}

/// Dispatches one HTTP body: a single message, a batch, or nothing.
pub(crate) async fn handle(shared: &Shared, payload: &Value) -> RpcOutcome {
    match payload {
        Value::Array(messages) => {
            if messages.is_empty() {
                return RpcOutcome::Reply(error_response(
                    Value::Null,
                    INVALID_REQUEST,
                    "an empty batch carries no request",
                ));
            }

            let mut replies = Vec::new();
            for message in messages {
                if let Some(reply) = handle_one(shared, message).await {
                    replies.push(reply);
                }
            }

            if replies.is_empty() {
                RpcOutcome::Accepted
            } else {
                RpcOutcome::Batch(replies)
            }
        }
        message => match handle_one(shared, message).await {
            Some(reply) => RpcOutcome::Reply(reply),
            None => RpcOutcome::Accepted,
        },
    }
}

/// Handles one message; `None` means "a notification, send nothing".
async fn handle_one(shared: &Shared, message: &Value) -> Option<Value> {
    let Value::Object(fields) = message else {
        return Some(error_response(
            Value::Null,
            INVALID_REQUEST,
            "a JSON-RPC message must be an object",
        ));
    };

    let id = fields.get("id").filter(|value| !value.is_null()).cloned();
    let Some(method) = fields.get("method").and_then(Value::as_str) else {
        return id.map(|id| {
            error_response(
                id,
                INVALID_REQUEST,
                "a JSON-RPC request must carry a method",
            )
        });
    };

    if let Some(version) = fields.get("jsonrpc").and_then(Value::as_str) {
        if version != "2.0" {
            return id.map(|id| {
                error_response(
                    id,
                    INVALID_REQUEST,
                    &format!("jsonrpc must be \"2.0\", not \"{version}\""),
                )
            });
        }
    }

    // A notification never gets a reply, whatever the method: that is what
    // "notification" means, and an MCP client does not read one.
    let id = id?;

    let params = fields.get("params").cloned().unwrap_or(Value::Null);

    match method {
        "initialize" => Some(success(id, initialize(shared, &params))),
        // `ping` must answer promptly and with an empty result.
        "ping" => Some(success(id, json!({}))),
        "tools/list" => Some(success(id, json!({"tools": tools::catalog()}))),
        "tools/call" => Some(call_tool(shared, id, &params).await),
        "resources/list" => Some(success(id, json!({"resources": resources::list()}))),
        "resources/read" => Some(read_resource(shared, id, &params).await),
        "prompts/list" => Some(success(id, json!({"prompts": resources::prompts()}))),
        "prompts/get" => Some(get_prompt(id, &params)),
        // A client may send these as a request by mistake; both are no-ops.
        "notifications/initialized" | "notifications/cancelled" => Some(success(id, json!({}))),
        other => Some(error_response(
            id,
            METHOD_NOT_FOUND,
            &format!("unknown method: {other}"),
        )),
    }
}

/// `initialize`: negotiate the version, publish capabilities and instructions.
fn initialize(shared: &Shared, params: &Value) -> Value {
    let requested = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or(PROTOCOL_VERSION);
    let negotiated = SUPPORTED_VERSIONS
        .iter()
        .find(|version| **version == requested)
        .copied()
        .unwrap_or(PROTOCOL_VERSION);

    json!({
        "protocolVersion": negotiated,
        "capabilities": {
            // Nothing here changes shape while a client is connected, so every
            // list is stable and `listChanged` is honestly false.
            "tools": {"listChanged": false},
            "resources": {"listChanged": false},
            "prompts": {"listChanged": false},
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "title": "Frida GUI Helper",
            "version": shared.deps().app_version,
        },
        "instructions": INSTRUCTIONS,
    })
}

/// `tools/call`: run one tool and record that it ran.
async fn call_tool(shared: &Shared, id: Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, INVALID_PARAMS, "tools/call needs a tool name");
    };
    // A name that exists nowhere in the registry is a protocol error, not a tool
    // failure: there is nothing to report as `isError`, and the client asked for
    // something this build does not ship.
    if !tools::is_known(name) {
        return error_response(id, INVALID_PARAMS, &format!("unknown tool: {name}"));
    }
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !arguments.is_object() {
        return error_response(id, INVALID_PARAMS, "arguments must be an object");
    }

    let outcome = match tools::call(shared, name, &arguments).await {
        Ok(outcome) => outcome,
        // A tool failure is a *result* with `isError`, not a protocol error: the
        // agent needs the message and the recovery hint, and a protocol error
        // would hide them from the model.
        Err(error) => ToolOutcome::failed(&error),
    };

    let failure = outcome.failure_message().map(str::to_owned);
    shared.record_call(name, timestamp(), failure.as_deref());

    success(id, outcome.into_result())
}

/// `resources/read`: one resource body, or an error naming the URI.
async fn read_resource(shared: &Shared, id: Value, params: &Value) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else {
        return error_response(id, INVALID_PARAMS, "resources/read needs a uri");
    };

    match resources::read(shared, uri).await {
        Ok(text) => success(
            id,
            json!({
                "contents": [{"uri": uri, "mimeType": "application/json", "text": text}],
            }),
        ),
        Err(error) => error_response(id, INVALID_PARAMS, &error.message),
    }
}

/// `prompts/get`: the rendered prompt, or an error naming it.
fn get_prompt(id: Value, params: &Value) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return error_response(id, INVALID_PARAMS, "prompts/get needs a name");
    };
    let arguments = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match resources::prompt(name, &arguments) {
        Ok(prompt) => success(id, prompt),
        Err(error) => error_response(id, INVALID_PARAMS, &error.message),
    }
}

/// A JSON-RPC success envelope.
pub(crate) fn success(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// A JSON-RPC error envelope.
pub(crate) fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    })
}

/// RFC 3339 in UTC, millisecond precision, as every timestamp field expects.
pub(crate) fn timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}
