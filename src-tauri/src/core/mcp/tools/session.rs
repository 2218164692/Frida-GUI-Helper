//! Sessions: start one injection, read its output, and stop or restart it.
//!
//! Starting a session is the only tool set that changes the device, so it is
//! also the only one that checks a precondition the engine cannot: whether
//! `frida-server` is actually running the version the desktop CLI speaks.
//! `checkServerReady` (on by default) turns the CLI's opaque failure into an
//! actionable one before a process is spawned.
//!
//! Two guardrails make the surface usable by an agent rather than a liability.
//! A second agent on a process that already has one is refused unless the caller
//! says `force`, because two Frida agents on one ART runtime overwrite each
//! other's Java hooks; and a failed attach collects redacted crash evidence, so
//! the answer explains *why* the process is gone instead of only that it is.

use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::core::adb::ServerState;
use crate::core::frida::{
    InjectMode, RestartOverrides, SessionId, SessionInfo, StartRequest, TargetKind,
};
use crate::core::script_hub::ScriptHub;
use crate::core::script_params::ParamValues;
use crate::core::storage::{DEFAULT_GADGET_HOST, DEFAULT_GADGET_TARGET};
use crate::error::{AppError, ErrorCode};
use crate::events::SessionState;

use super::super::{McpDeps, Shared};
use super::device::redacted_crash_evidence;
use super::session_logs::{self, LogFilters};
use super::ToolOutcome;
use super::{
    bounded, bounded_wait, connection, connection_label, encode, flag, inject_mode, matches_query,
    ok, optional_str, param_values, params_error, require_str, serial_argument, string_list,
    string_map, target_kind, timeout_ms, ToolFuture,
};

/// How often a waiting tool re-reads the session state.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Longest `run_and_collect_logs` waits for output.
const MAX_COLLECT_WAIT_MS: u64 = 120_000;

/// Longest `read_session_logs` long-polls.
const MAX_POLL_WAIT_MS: u64 = 60_000;

/// Longest a start waits for the script to attach.
const MAX_READY_WAIT_MS: u64 = 30_000;

tool_entries! {
    "start_session" => (
        "Start one Frida session: attach to a running process or spawn a package and inject a \
         script. Supply the script as `scriptSource`, as `scriptId` from the local library, or \
         as `hubTemplateId` from the curated catalog — exactly one. `values` fills the \
         `@frida-gui` parameters the script declares. With `checkServerReady` (default true) a \
         stopped or mismatched `frida-server` is refused before anything is spawned. \
         `waitForReadyMs` (default 5000) waits for the attach to be confirmed; on failure \
         redacted crash evidence is collected when `collectCrashOnFailure` is true. A target \
         that already has a live session is refused unless `force` is true, because two \
         agents on one process overwrite each other's Java hooks — prefer call_rpc, \
         eval_in_session, or restart_session on the live session. `extraArgs` adds Frida CLI \
         flags (e.g. --runtime=v8) and `env` adds environment overrides. Returns the session \
         snapshot; poll read_session_logs for its output. In Gadget mode (`isGadget` or a \
         saved Gadget connection) omit `serial`, `target`, and `targetKind`: the one process a \
         gadget exposes is named `Gadget`, and spawn is refused because the gadget already \
         lives inside the running app.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial; omit in remote or Gadget mode."},
                "remoteHost": {"type": "string", "description": "Remote frida-server or Gadget host:port, e.g. 127.0.0.1:7891; overrides the saved connection."},
                "token": {"type": "string", "description": "Bearer token the remote server requires; a secret, never echoed."},
                "isGadget": {"type": "boolean", "default": false, "description": "Target a frida-gadget endpoint; defaults remoteHost to 127.0.0.1:27042."},
                "mode": {"type": "string", "enum": ["attach", "spawn"]},
                "targetKind": {"type": "string", "enum": ["pid", "package", "name"], "description": "Omit in Gadget mode: defaults to name."},
                "target": {"type": "string", "description": "A pid, package name, or process name. Omit in Gadget mode: defaults to Gadget."},
                "scriptSource": {"type": "string"},
                "scriptId": {"type": "string", "description": "Id of a saved local script."},
                "hubTemplateId": {"type": "string", "description": "Id of a Script Hub template."},
                "scriptName": {"type": "string", "description": "Label for the session tab."},
                "values": {"type": "object", "description": "Values for the script's @frida-gui parameters."},
                "checkServerReady": {"type": "boolean", "default": true},
                "waitForReadyMs": {"type": "integer", "minimum": 0, "maximum": 30000, "default": 5000, "description": "Wait this long for the attach to be confirmed; 0 returns as soon as the CLI is spawned."},
                "force": {"type": "boolean", "default": false, "description": "Attach even when another live session targets the same process."},
                "extraArgs": {"type": "array", "items": {"type": "string"}, "description": "Extra Frida CLI flags, e.g. --runtime=v8."},
                "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Environment overrides for the spawned CLI."},
                "collectCrashOnFailure": {"type": "boolean", "default": true, "description": "Collect redacted crash evidence when the attach fails."},
            },
            "required": ["mode"],
            "additionalProperties": false,
        }),
        start_session
    ),
    "run_and_collect_logs" => (
        "Start a session with the same parameters as start_session, watch its output for \
         `waitMs` (default 3000, max 120000), and return the session plus the lines it \
         produced. It stops early when the session exits or `maxLines` (default 200) arrive. \
         `stopAfterWait` ends the session before returning, which is what a one-shot hook \
         wants. Filter the evidence with `query`, `regex`, and `excludeRegex`; `includeMeta` \
         (default false) keeps the CLI's banner lines; `dedupe` collapses consecutive identical \
         lines and counts them in `repeatCount`; `aggregate` groups matches by event key. When \
         the session fails and `collectCrashOnFailure` is true the answer carries redacted \
         `crashEvidence`. This is the shortest path from a script to its evidence. It accepts \
         the same Gadget parameters as start_session (`isGadget`, no serial, no target).",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial; omit in remote or Gadget mode."},
                "remoteHost": {"type": "string", "description": "Remote frida-server or Gadget host:port; overrides the saved connection."},
                "token": {"type": "string", "description": "Bearer token the remote server requires; a secret, never echoed."},
                "isGadget": {"type": "boolean", "default": false, "description": "Target a frida-gadget endpoint; defaults remoteHost to 127.0.0.1:27042."},
                "mode": {"type": "string", "enum": ["attach", "spawn"]},
                "targetKind": {"type": "string", "enum": ["pid", "package", "name"], "description": "Omit in Gadget mode: defaults to name."},
                "target": {"type": "string", "description": "Omit in Gadget mode: defaults to Gadget."},
                "scriptSource": {"type": "string"},
                "scriptId": {"type": "string"},
                "hubTemplateId": {"type": "string"},
                "scriptName": {"type": "string"},
                "values": {"type": "object"},
                "checkServerReady": {"type": "boolean", "default": true},
                "waitForReadyMs": {"type": "integer", "minimum": 0, "maximum": 30000, "default": 5000},
                "force": {"type": "boolean", "default": false},
                "extraArgs": {"type": "array", "items": {"type": "string"}},
                "env": {"type": "object", "additionalProperties": {"type": "string"}},
                "collectCrashOnFailure": {"type": "boolean", "default": true},
                "waitMs": {"type": "integer", "minimum": 0, "maximum": 120000, "default": 3000},
                "stopAfterWait": {"type": "boolean", "default": false},
                "maxLines": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
                "includeMeta": {"type": "boolean", "default": false},
                "query": {"type": "string", "description": "Case-insensitive substring the line must contain."},
                "regex": {"type": "string", "description": "Rust-regex-lite pattern the line must match."},
                "excludeRegex": {"type": "string", "description": "Pattern that removes a line when it matches."},
                "dedupe": {"type": "boolean", "default": false},
                "aggregate": {"type": "boolean", "default": false},
            },
            "required": ["mode"],
            "additionalProperties": false,
        }),
        run_and_collect
    ),
    "list_sessions" => (
        "List every known session, newest first: id, serial, target, script name, state \
         (`starting`, `running`, `stopping`, `exited`, `failed`), pid, script id, values, \
         runner, crash evidence, start and end time, duration, and retained line count. \
         Filter with `serial`, `state`, a case-insensitive `target` substring, or \
         `activeOnly` (default false) for the sessions that are still live.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string"},
                "state": {"type": "string", "enum": ["starting", "running", "stopping", "exited", "failed"]},
                "target": {"type": "string", "description": "Case-insensitive substring of the target."},
                "activeOnly": {"type": "boolean", "default": false},
            },
            "additionalProperties": false,
        }),
        list_sessions
    ),
    "read_session_logs" => (
        "Read one session's retained output, optionally only newer than `sinceSeq`. `limit` \
         keeps the newest N (default 200, max 1000); `stream` keeps one pipe (`stdout`, \
         `stderr`, or `system`); `query` keeps lines mentioning a substring; `regex` and \
         `excludeRegex` keep and drop lines by pattern. Runner banner lines are excluded \
         unless `includeMeta` is true. `dedupe` collapses consecutive identical lines into \
         one with `repeatCount`, and `aggregate` groups the matches by event key. `waitMs` \
         long-polls (max 60000) and returns as soon as `minMatches` (default 1) matching lines \
         exist, or when the session exits. The answer carries `nextSeq` for the next call.",
        json!({
            "type": "object",
            "properties": {
                "sessionId": {"type": "string"},
                "sinceSeq": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
                "stream": {"type": "string", "enum": ["stdout", "stderr", "system"]},
                "query": {"type": "string"},
                "regex": {"type": "string"},
                "excludeRegex": {"type": "string"},
                "includeMeta": {"type": "boolean", "default": false},
                "dedupe": {"type": "boolean", "default": false},
                "aggregate": {"type": "boolean", "default": false},
                "minMatches": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 1},
                "waitMs": {"type": "integer", "minimum": 0, "maximum": 60000, "default": 0},
            },
            "required": ["sessionId"],
            "additionalProperties": false,
        }),
        read_logs
    ),
    "stop_session" => (
        "Stop one session and wait for its process to be gone. Idempotent: a session that \
         already ended is reported as it stands rather than as an error.",
        json!({
            "type": "object",
            "properties": {"sessionId": {"type": "string"}},
            "required": ["sessionId"],
            "additionalProperties": false,
        }),
        stop_session
    ),
    "restart_session" => (
        "Stop one session — confirming its process exited — and start a fresh one from the \
         original request, optionally with overrides: a new `scriptSource`, `scriptId`, or \
         `hubTemplateId`, a new `scriptName`, new `values` (merged onto the original ones \
         unless `mergeValues` is false), `extraArgs`, and `env`. Use this after editing a \
         script that was injected by source rather than by id, instead of starting a second \
         concurrent session: the new process gets the new script and the old one is never left \
         attached. `waitForReadyMs` (default 5000) waits for the attach; on failure redacted \
         crash evidence is collected when `collectCrashOnFailure` is true.",
        json!({
            "type": "object",
            "properties": {
                "sessionId": {"type": "string"},
                "scriptSource": {"type": "string"},
                "scriptId": {"type": "string"},
                "hubTemplateId": {"type": "string"},
                "scriptName": {"type": "string"},
                "values": {"type": "object"},
                "mergeValues": {"type": "boolean", "default": true},
                "extraArgs": {"type": "array", "items": {"type": "string"}},
                "env": {"type": "object", "additionalProperties": {"type": "string"}},
                "remoteHost": {"type": "string", "description": "Replace the session's remote frida-server or Gadget host:port for this restart."},
                "token": {"type": "string", "description": "Replace the remote token for this restart; a secret, never echoed."},
                "isGadget": {"type": "boolean", "description": "Restart against a frida-gadget endpoint; defaults remoteHost to 127.0.0.1:27042 when the session named none."},
                "waitForReadyMs": {"type": "integer", "minimum": 0, "maximum": 30000, "default": 5000},
                "collectCrashOnFailure": {"type": "boolean", "default": true},
            },
            "required": ["sessionId"],
            "additionalProperties": false,
        }),
        restart_session
    ),
    "call_rpc" => (
        "Call one export the live script declares through `rpc.exports`, with `args` as the \
         positional arguments array (default []). This is how a long-lived session answers a \
         new question without being restarted: prefer it over start_session on a target that \
         already has a session. `timeoutMs` defaults to 10000 (100..60000). Only the structured \
         bridge runner has an RPC surface; a CLI-run session is refused with an explanation. \
         Returns the export's value.",
        json!({
            "type": "object",
            "properties": {
                "sessionId": {"type": "string"},
                "method": {"type": "string", "description": "Name of an rpc.exports entry."},
                "args": {"type": "array", "description": "Positional arguments; default []."},
                "timeoutMs": {"type": "integer", "minimum": 100, "maximum": 60000, "default": 10000},
            },
            "required": ["sessionId", "method"],
            "additionalProperties": false,
        }),
        call_rpc
    ),
    "eval_in_session" => (
        "Evaluate one JavaScript expression in the live script's own realm and return its \
         value. Use it for ad-hoc inspection — read a global, call a helper the script already \
         exposes — without re-injecting: prefer it over starting a second session on the same \
         target. `timeoutMs` defaults to 10000 (100..60000). As with call_rpc, a CLI-run \
         session has no evaluation channel and is refused with an explanation.",
        json!({
            "type": "object",
            "properties": {
                "sessionId": {"type": "string"},
                "code": {"type": "string", "description": "JavaScript expression to evaluate."},
                "timeoutMs": {"type": "integer", "minimum": 100, "maximum": 60000, "default": 10000},
            },
            "required": ["sessionId", "code"],
            "additionalProperties": false,
        }),
        eval_in_session
    ),
}

/// Everything one injection needs, resolved from the call arguments.
struct StartArgs {
    serial: String,
    is_gadget: bool,
    remote_host: Option<String>,
    token: Option<String>,
    mode: InjectMode,
    target_kind: TargetKind,
    target: String,
    script_name: String,
    script_source: String,
    script_id: Option<String>,
    values: ParamValues,
    check_server_ready: bool,
    wait_for_ready_ms: u64,
    force: bool,
    extra_args: Vec<String>,
    env: std::collections::BTreeMap<String, String>,
    collect_crash_on_failure: bool,
}

impl StartArgs {
    /// The package the crash evidence should be narrowed to, when the target is
    /// one.
    fn package_hint(&self) -> Option<String> {
        (self.target_kind == TargetKind::Package).then(|| self.target.clone())
    }

    /// The engine's request for this call.
    fn request(self) -> StartRequest {
        StartRequest {
            serial: self.serial,
            is_gadget: self.is_gadget,
            remote_host: self.remote_host,
            token: self.token,
            mode: self.mode,
            target_kind: self.target_kind,
            target: self.target,
            script_name: self.script_name,
            script_source: self.script_source,
            script_id: self.script_id,
            values: self.values,
            extra_args: self.extra_args,
            env: self.env,
            // A log file is a desktop preference the settings panel owns; an MCP
            // session keeps its output in the retained ring.
            log_file: None,
            max_log_file_bytes: super::super::super::frida::DEFAULT_MAX_LOG_FILE_BYTES,
        }
    }
}

/// The script a call asked for.
struct ResolvedScript {
    source: String,
    name: String,
    id: Option<String>,
}

/// Reads the start-session arguments and resolves the script to inject.
fn start_args(shared: &Shared, arguments: &Value) -> Result<StartArgs, AppError> {
    let connection = connection(shared, arguments);
    let is_gadget = connection.is_gadget;
    let serial = connection_label(serial_argument(arguments, &connection)?, &connection);
    let mode = inject_mode(arguments, "mode")?;

    // A gadget exposes exactly one process, named `Gadget`, and its caller has
    // nothing to choose: the defaults are the request, so both fields may be
    // omitted there and only there.
    let target_kind = match optional_str(arguments, "targetKind") {
        Some(_) => target_kind(arguments, "targetKind")?,
        None if is_gadget => TargetKind::Name,
        None => return Err(params_error("targetKind is required and must not be blank")),
    };
    let target = match optional_str(arguments, "target") {
        Some(target) => target,
        None if is_gadget => DEFAULT_GADGET_TARGET.to_owned(),
        None => return Err(params_error("target is required and must not be blank")),
    };

    let script = resolve_script(shared, arguments)?;
    let script_name = optional_str(arguments, "scriptName").unwrap_or(script.name);

    Ok(StartArgs {
        serial,
        is_gadget,
        remote_host: connection.remote_host,
        token: connection.token,
        mode,
        target_kind,
        target,
        script_name,
        script_source: script.source,
        script_id: script.id,
        values: param_values(arguments, "values")?,
        check_server_ready: flag(arguments, "checkServerReady", true),
        wait_for_ready_ms: bounded_wait(arguments, "waitForReadyMs", 5000, MAX_READY_WAIT_MS),
        force: flag(arguments, "force", false),
        extra_args: string_list(arguments, "extraArgs")?,
        env: string_map(arguments, "env")?.unwrap_or_default(),
        collect_crash_on_failure: flag(arguments, "collectCrashOnFailure", true),
    })
}

/// The script to inject, resolved from exactly one of three sources.
fn resolve_script(shared: &Shared, arguments: &Value) -> Result<ResolvedScript, AppError> {
    if let Some(source) = optional_str(arguments, "scriptSource") {
        return Ok(ResolvedScript {
            source,
            name: String::new(),
            id: None,
        });
    }

    if let Some(id) = optional_str(arguments, "scriptId") {
        let script = shared
            .deps()
            .storage
            .scripts()
            .list()
            .into_iter()
            .find(|script| script.id == id)
            .ok_or_else(|| params_error(&format!("no saved script has the id {id}")))?;

        return Ok(ResolvedScript {
            source: script.source,
            name: script.name,
            id: Some(id),
        });
    }

    if let Some(id) = optional_str(arguments, "hubTemplateId") {
        let template = ScriptHub::get(&id)
            .ok_or_else(|| params_error(&format!("the Script Hub ships no template {id}")))?;

        return Ok(ResolvedScript {
            source: template.source.to_owned(),
            name: template.name.to_owned(),
            id: Some(id),
        });
    }

    Err(params_error(
        "provide the script as scriptSource, scriptId, or hubTemplateId",
    ))
}

/// Refuses to inject when the endpoint has no usable `frida-server`.
async fn require_server_ready(deps: &McpDeps, args: &StartArgs) -> Result<(), AppError> {
    let serial = args.serial.as_str();
    let host = args.remote_host.as_deref().unwrap_or(DEFAULT_GADGET_HOST);
    let status = if args.is_gadget {
        deps.adb
            .gadget_server_status(host, args.token.as_deref())
            .await?
    } else if args.remote_host.is_some() {
        deps.adb
            .remote_server_status(host, args.token.as_deref())
            .await?
    } else if deps.adb.is_ios_serial(serial) {
        deps.adb.usb_frida_server_status(serial).await?
    } else {
        deps.adb.server_status(serial, None).await?
    };
    if status.is_ready() {
        return Ok(());
    }

    let detail = status.error.clone().unwrap_or_else(|| {
        format!(
            "the device server is {:?} and could not be verified",
            status.state
        )
    });
    let code = match status.state {
        ServerState::Mismatch => ErrorCode::ServerVersionMismatch,
        ServerState::Unavailable => ErrorCode::DeviceNotFound,
        _ => ErrorCode::ServerNotRunning,
    };

    let remedy = if args.is_gadget {
        "Start the app that embeds the gadget, and check that its gadget listens on the host:port you named (default 127.0.0.1:27042), or run_preflight to diagnose the endpoint first, then retry."
    } else if args.remote_host.is_some() {
        "Check that the remote frida-server is running, that the host:port is reachable, and that the token is right, or run_preflight to diagnose the endpoint first, then retry."
    } else if deps.adb.is_ios_serial(serial) {
        "A jailbroken iPhone runs frida-server from its own LaunchDaemon: check that the package is installed and running on the device, or run_preflight to diagnose the USB device first, then retry."
    } else {
        "Call start_frida_server to push and launch the matching binary, or run_preflight to diagnose device, root, and version first, then retry."
    };

    Err(AppError::new(
        code,
        format!("frida-server is not ready on {serial}, so the injection was not attempted"),
    )
    .with_detail(format!("{detail}. {remedy}")))
}

/// `start_session`.
fn start_session<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let resolved = start_args(shared, arguments)?;

        let warnings = guard_concurrency(deps, &resolved)?;

        if resolved.check_server_ready {
            require_server_ready(deps, &resolved).await?;
        }

        let package = resolved.package_hint();
        let wait_ms = resolved.wait_for_ready_ms;
        let collect = resolved.collect_crash_on_failure;
        let started = deps.frida.start(resolved.request()).await?;
        let id = started.session_id.clone();

        let session = match settle(deps, started, wait_ms, package, collect).await {
            Ok(session) => session,
            Err(outcome) => return Ok(outcome),
        };

        let mut payload = json!({
            "sessionId": id.as_str(),
            "session": encode(&session),
        });
        if !warnings.is_empty() {
            payload["warnings"] = json!(warnings);
        }

        ok(payload)
    })
}

/// `run_and_collect_logs`.
fn run_and_collect<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let resolved = start_args(shared, arguments)?;
        let wait_ms = bounded_wait(arguments, "waitMs", 3000, MAX_COLLECT_WAIT_MS);
        let max_lines = bounded(arguments, "maxLines", 200, 1000);
        let stop_after = flag(arguments, "stopAfterWait", false);
        let filters = LogFilters::from_arguments(arguments)?;
        let dedupe = flag(arguments, "dedupe", false);
        let aggregate = flag(arguments, "aggregate", false);
        let package = resolved.package_hint();
        let collect = resolved.collect_crash_on_failure;
        let ready_ms = resolved.wait_for_ready_ms;

        let warnings = guard_concurrency(deps, &resolved)?;

        if resolved.check_server_ready {
            require_server_ready(deps, &resolved).await?;
        }

        let mut session = deps.frida.start(resolved.request()).await?;
        let id = session.session_id.clone();
        session = match settle(deps, session, ready_ms, package.clone(), collect).await {
            Ok(session) => session,
            Err(outcome) => return Ok(outcome),
        };
        let deadline = Instant::now() + Duration::from_millis(wait_ms);

        let mut collected: Vec<crate::core::frida::SessionLogEntry> = Vec::new();
        let mut cursor = 0u64;
        let mut timed_out = true;
        loop {
            let entries = deps.frida.logs(&id, Some(cursor)).unwrap_or_default();
            if let Some(last) = entries.last() {
                cursor = last.sequence;
            }
            collected.extend(entries);

            if collected.len() >= max_lines {
                timed_out = false;
                break;
            }
            if !is_live(deps, &id) {
                // The process ended on its own: the caller has all the evidence
                // there is, so waiting out the budget would only add latency.
                timed_out = false;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }

        let matched_entries = filters.apply(&collected);
        let matched = matched_entries.len();
        let mut entries = matched_entries;
        if entries.len() > max_lines {
            // Keep the newest lines, exactly as read_session_logs does: the
            // newest line is the evidence that just arrived.
            let excess = entries.len() - max_lines;
            entries.drain(..excess);
        }

        if stop_after {
            session = deps.frida.stop(&id).await?;
        } else if let Some(latest) = deps.frida.get(&id) {
            session = latest;
        }

        let rendered = session_logs::render(&entries, dedupe);
        let mut payload = json!({
            "sessionId": id.as_str(),
            "session": encode(&session),
            "returned": rendered.len(),
            "entries": rendered,
            "matched": matched,
            "truncated": matched > entries.len(),
            "nextSeq": cursor,
            "timedOut": timed_out,
            "waitMs": wait_ms,
        });
        if aggregate {
            payload["aggregated"] = json!(session_logs::aggregate(&entries));
        }
        if !warnings.is_empty() {
            payload["warnings"] = json!(warnings);
        }

        if session.state == SessionState::Failed && collect {
            if let Some(evidence) = evidence_for(deps, &session.serial, package).await {
                deps.frida.attach_crash_evidence(&id, evidence.clone());
                payload["crashEvidence"] = evidence;
                if let Some(updated) = deps.frida.get(&id) {
                    payload["session"] = encode(&updated);
                }
            }
        }

        ok(payload)
    })
}

/// `list_sessions`.
fn list_sessions<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let serial = optional_str(arguments, "serial");
        let state = match optional_str(arguments, "state") {
            Some(raw) => Some(parse_state(&raw)?),
            None => None,
        };
        let target = optional_str(arguments, "target");
        let active_only = flag(arguments, "activeOnly", false);

        let sessions: Vec<SessionInfo> = shared
            .deps()
            .frida
            .list()
            .into_iter()
            .filter(|session| {
                serial
                    .as_deref()
                    .map_or(true, |serial| session.serial == serial)
            })
            .filter(|session| state.map_or(true, |state| session.state == state))
            .filter(|session| {
                target
                    .as_deref()
                    .map_or(true, |target| matches_query(&session.target, target))
            })
            .filter(|session| !active_only || is_active(session.state))
            .collect();

        ok(json!({"sessions": encode(&sessions), "count": sessions.len()}))
    })
}

/// `read_session_logs`.
fn read_logs<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let id = SessionId::from(require_str(arguments, "sessionId")?);
        let since = arguments.get("sinceSeq").and_then(Value::as_u64);
        let limit = bounded(arguments, "limit", 200, 1000);
        let minimum = bounded(arguments, "minMatches", 1, 1000);
        let wait_ms = bounded_wait(arguments, "waitMs", 0, MAX_POLL_WAIT_MS);
        let filters = LogFilters::from_arguments(arguments)?;
        let dedupe = flag(arguments, "dedupe", false);
        let aggregate = flag(arguments, "aggregate", false);

        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        let retained = loop {
            let entries = deps.frida.logs(&id, since)?;
            let matches = entries.iter().filter(|entry| filters.keep(entry)).count();

            // Return as soon as enough matching lines exist: that is the whole
            // point of long-polling, and staying asleep would waste the wait.
            if matches >= minimum || Instant::now() >= deadline || !is_live(deps, &id) {
                break entries;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        };

        let matched_entries = filters.apply(&retained);
        let matched = matched_entries.len();
        let mut entries = matched_entries;
        if matched > limit {
            entries.drain(..matched - limit);
        }
        let next_seq = retained
            .last()
            .map_or(since.unwrap_or_default(), |entry| entry.sequence);

        let rendered = session_logs::render(&entries, dedupe);
        let mut payload = json!({
            "sessionId": id.as_str(),
            "returned": rendered.len(),
            "entries": rendered,
            "matched": matched,
            "truncated": matched > entries.len(),
            "nextSeq": next_seq,
        });
        if aggregate {
            payload["aggregated"] = json!(session_logs::aggregate(&entries));
        }

        ok(payload)
    })
}

/// `stop_session`.
fn stop_session<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let id = SessionId::from(require_str(arguments, "sessionId")?);

        let stopped = shared.deps().frida.stop(&id).await?;

        ok(json!({"sessionId": id.as_str(), "session": encode(&stopped)}))
    })
}

/// `restart_session`.
fn restart_session<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let id = SessionId::from(require_str(arguments, "sessionId")?);
        let overrides = restart_overrides(shared, arguments)?;
        let collect = flag(arguments, "collectCrashOnFailure", true);

        let restarted = deps.frida.restart_with_overrides(&id, overrides).await?;
        let next_id = restarted.session_id.clone();
        let package =
            (restarted.target_kind == TargetKind::Package).then(|| restarted.target.clone());
        let wait_ms = bounded_wait(arguments, "waitForReadyMs", 5000, MAX_READY_WAIT_MS);

        let session = match settle(deps, restarted, wait_ms, package, collect).await {
            Ok(session) => session,
            Err(outcome) => return Ok(outcome),
        };

        ok(json!({
            "sessionId": next_id.as_str(),
            "previousSessionId": id.as_str(),
            "session": encode(&session),
        }))
    })
}

/// `call_rpc`.
fn call_rpc<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let id = SessionId::from(require_str(arguments, "sessionId")?);
        let method = require_str(arguments, "method")?.to_owned();
        let args = argument_list(arguments)?;
        let timeout = timeout_ms(arguments);

        let result = shared
            .deps()
            .frida
            .call_rpc(&id, &method, args, timeout)
            .await?;

        ok(json!({
            "sessionId": id.as_str(),
            "method": method,
            "result": result,
        }))
    })
}

/// `eval_in_session`.
fn eval_in_session<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let id = SessionId::from(require_str(arguments, "sessionId")?);
        let code = require_str(arguments, "code")?;
        let timeout = timeout_ms(arguments);

        let result = shared
            .deps()
            .frida
            .eval_in_session(&id, code, timeout)
            .await?;

        ok(json!({"sessionId": id.as_str(), "result": result}))
    })
}

/// Refuses a second agent on a live target, or warns when the caller insists.
///
/// Two Frida agents attached to one process each install their own interceptor
/// on the same ART runtime, and the second replaces the first's Java method
/// implementations. That is occasionally what a caller wants, so it is a
/// warning when forced rather than a permanent refusal.
fn guard_concurrency(deps: &McpDeps, args: &StartArgs) -> Result<Vec<Value>, AppError> {
    let pid = match args.target_kind {
        TargetKind::Pid => args.target.trim().parse::<u32>().ok(),
        TargetKind::Package | TargetKind::Name => None,
    };
    let active = deps
        .frida
        .active_for_target(&args.serial, &args.target, pid);

    if active.is_empty() {
        return Ok(Vec::new());
    }

    let ids: Vec<&str> = active
        .iter()
        .map(|session| session.session_id.as_str())
        .collect();

    if !args.force {
        return Err(params_error(&format!(
            "{} is already targeted by session(s) {} on {}",
            args.target,
            ids.join(", "),
            args.serial
        ))
        .with_detail(
            "Use call_rpc or eval_in_session on the live session to ask a new question, restart_session to re-inject a changed script, or stop_session to end it. Pass \"force\": true to attach a second agent anyway — but note that two Frida agents on one process overwrite each other's ART Java hooks.",
        ));
    }

    Ok(vec![json!({
        "kind": "duplicate-agent",
        "message": format!(
            "Sessions {} are already attached to {} on {}. Two Frida agents on one process can overwrite each other's ART Java hooks.",
            ids.join(", "),
            args.target,
            args.serial
        ),
    })])
}

/// Waits for one session to attach, collecting evidence when it cannot.
///
/// The failure carries the `sessionId` and, when collection succeeded, the
/// redacted `crashEvidence` — an attach that failed because the process died is
/// explained by the tombstone, not by the timeout.
async fn settle(
    deps: &McpDeps,
    started: SessionInfo,
    wait_ms: u64,
    package: Option<String>,
    collect: bool,
) -> Result<SessionInfo, ToolOutcome> {
    let id = started.session_id.clone();
    if wait_ms == 0 {
        return Ok(started);
    }

    match deps
        .frida
        .wait_ready(&id, Duration::from_millis(wait_ms))
        .await
    {
        Ok(session) => Ok(session),
        Err(error) => {
            let mut extra = json!({"sessionId": id.as_str()});

            if collect {
                if let Some(evidence) = evidence_for(deps, &started.serial, package).await {
                    deps.frida.attach_crash_evidence(&id, evidence.clone());
                    extra["crashEvidence"] = evidence;
                }
            }

            Err(ToolOutcome::failed_with(&error, extra))
        }
    }
}

/// Redacted crash evidence for one device, when the device answers at all.
async fn evidence_for(deps: &McpDeps, serial: &str, package: Option<String>) -> Option<Value> {
    let evidence = deps
        .adb
        .collect_crash_evidence(serial, package.as_deref())
        .await
        .ok()?;

    Some(redacted_crash_evidence(deps, &evidence))
}

/// The restart overrides a call asked for.
fn restart_overrides(shared: &Shared, arguments: &Value) -> Result<RestartOverrides, AppError> {
    let mut overrides = RestartOverrides {
        merge_values: flag(arguments, "mergeValues", true),
        ..RestartOverrides::default()
    };

    if let Some(source) = optional_str(arguments, "scriptSource") {
        overrides.script_source = Some(source);
    } else if arguments.get("scriptId").is_some() || arguments.get("hubTemplateId").is_some() {
        let resolved = resolve_script(shared, arguments)?;
        overrides.script_source = Some(resolved.source);
        overrides.script_id = resolved.id;
        if overrides.script_name.is_none() {
            overrides.script_name = Some(resolved.name);
        }
    }

    overrides.script_name = optional_str(arguments, "scriptName").or(overrides.script_name);
    if arguments
        .get("values")
        .is_some_and(|value| !value.is_null())
    {
        overrides.values = Some(param_values(arguments, "values")?);
    }
    if arguments.get("extraArgs").is_some() {
        overrides.extra_args = Some(string_list(arguments, "extraArgs")?);
    }
    overrides.env = string_map(arguments, "env")?;

    // A restart re-runs the original request, so an endpoint is an *override* of
    // that request and never an inheritance from the saved settings: falling back
    // to the saved value would turn a USB session remote just because the save
    // changed. A token alone re-targets the endpoint the session already uses.
    if optional_str(arguments, "remoteHost").is_some() {
        let resolved = connection(shared, arguments);
        overrides.remote_host = resolved.remote_host;
        overrides.token = resolved.token;
    }
    if let Some(token) = optional_str(arguments, "token") {
        shared.deps().diagnostics.register_secret(token.clone());
        overrides.token = Some(token);
    }

    // A gadget restart is a transport override, exactly like an endpoint: the
    // original request keeps everything else, and the loopback default fills in
    // when the caller named no host.
    if flag(arguments, "isGadget", false) {
        let resolved = connection(shared, arguments);
        overrides.is_gadget = Some(true);
        overrides.remote_host = resolved.remote_host;
        overrides.token = resolved.token.or(overrides.token);
    }

    Ok(overrides)
}

/// The positional arguments of an `call_rpc` invocation.
fn argument_list(arguments: &Value) -> Result<Vec<Value>, AppError> {
    let Some(value) = arguments.get("args") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }

    value
        .as_array()
        .cloned()
        .ok_or_else(|| params_error("args must be an array of positional arguments"))
}

/// Whether one session is still producing output.
fn is_live(deps: &McpDeps, id: &SessionId) -> bool {
    deps.frida
        .list()
        .iter()
        .any(|session| &session.session_id == id && is_active(session.state))
}

/// Whether a state can still produce output.
fn is_active(state: SessionState) -> bool {
    matches!(
        state,
        SessionState::Starting | SessionState::Running | SessionState::Stopping
    )
}

/// One session state by wire name.
fn parse_state(raw: &str) -> Result<SessionState, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "starting" => Ok(SessionState::Starting),
        "running" => Ok(SessionState::Running),
        "stopping" => Ok(SessionState::Stopping),
        "exited" => Ok(SessionState::Exited),
        "failed" => Ok(SessionState::Failed),
        other => Err(params_error(&format!(
            "state must be one of starting, running, stopping, exited, failed, not \"{other}\""
        ))),
    }
}
