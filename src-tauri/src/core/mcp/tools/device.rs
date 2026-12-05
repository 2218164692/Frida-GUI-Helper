//! Devices, `frida-server`, pre-flight, palette operations, and the app log.
//!
//! Every tool here that names a serial takes it from the caller: nothing in this
//! module guesses which attached device was meant. The one behavioural rule that
//! is not a one-line delegation is [`start_server`], which mirrors the IPC
//! command's fallback to a verified cache artifact — an agent asking to start the
//! server must get the same result the Start button gives.

use std::path::PathBuf;

use serde_json::{json, Value};

use crate::core::adb::{CrashEvidence, DevicePlatform, ServerStartRequest};
use crate::core::operations::OperationId;
use crate::core::preflight::{
    CheckId, InjectionMode, PreflightContext, Target, TargetKind as PreflightTargetKind,
};
use crate::core::toolchain::{Abi, ServerRequest, Tool};
use crate::error::{AppError, ErrorCode};
use crate::events::LogLevel;

use super::super::{McpDeps, Shared};
use super::{
    bounded, connection, connection_label, encode, flag, matches_query, ok, optional_str,
    params_error, require_str, serial_argument, ToolFuture,
};

tool_entries! {
    "list_devices" => (
        "List every transport `adb` reports, with its state (`device`, `unauthorized`, \
         `offline`) and model. This is how you pick the `serial` every other device tool \
         requires; an unauthorized device is listed but cannot be used yet.",
        json!({"type": "object", "properties": {}, "additionalProperties": false}),
        list_devices
    ),
    "list_processes" => (
        "List the processes running on one device, sorted by name then pid. Filter with \
         `query` (a case-insensitive substring of the process name or pid) and cap the \
         answer with `limit` (default 100, max 1000). Use this to find a `name` target or \
         a `pid` to attach to. Name either a `serial` from list_devices or a `remoteHost` \
         (`host:port`) frida-server; with neither, the saved remote connection is used. \
         Set `isGadget` to address a frida-gadget endpoint (default `127.0.0.1:27042`). \
         A remote list is what the server itself reports, so it works where a restricted \
         `adb shell` cannot run `ps`; a USB iPhone is listed over Frida's own transport, \
         which needs no `adb` at all.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial from list_devices; omit in remote or Gadget mode."},
                "remoteHost": {"type": "string", "description": "Remote frida-server or gadget host:port, e.g. 127.0.0.1:7891; overrides the saved connection."},
                "token": {"type": "string", "description": "Bearer token the remote server requires; a secret, never echoed."},
                "isGadget": {"type": "boolean", "default": false, "description": "Address a frida-gadget endpoint instead of a frida-server."},
                "query": {"type": "string", "description": "Case-insensitive substring of the name or pid."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
            },
            "additionalProperties": false,
        }),
        list_processes
    ),
    "list_apps" => (
        "List the packages installed on one device, or the bundles one remote endpoint or \
         frida-gadget reports. Third-party entries only unless `includeSystem` is true. Filter \
         with `query` (a case-insensitive substring of the package or display name) and cap the \
         answer with `limit` (default 100, max 1000). A package name is a valid `package` target \
         for spawn or attach. Name either a `serial` or a `remoteHost`; a USB iPhone and a Gadget \
         are listed with `frida-ps`, so neither needs an `adb` channel.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial from list_devices; omit in remote or Gadget mode."},
                "remoteHost": {"type": "string", "description": "Remote frida-server or gadget host:port; overrides the saved connection."},
                "token": {"type": "string", "description": "Bearer token the remote server requires; a secret, never echoed."},
                "isGadget": {"type": "boolean", "default": false, "description": "Address a frida-gadget endpoint instead of a frida-server."},
                "includeSystem": {"type": "boolean", "default": false},
                "query": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100},
            },
            "additionalProperties": false,
        }),
        list_apps
    ),
    "get_server_status" => (
        "Read the device's `frida-server` state without changing anything: `running`, \
         `stopped`, `mismatch`, `degraded`, or `unavailable`, plus the pid, the remote path, \
         and the versions the binary and the desktop CLI report. Omitting `remotePath` inspects \
         the default path and auto-discovers a matching on-device `frida-server*` binary, which \
         is what start_frida_server and run_preflight do. `state` is `running` with \
         `versionMatch` true only when injection can work: that is the cheapest precondition \
         check before start_session. Name either a `serial` or a `remoteHost`; in remote \
         mode the answer describes the endpoint (`path` is `remote://host:port`) and the \
         token is used but never echoed. With `isGadget` the path is `gadget://host:port`, \
         and a USB iPhone reports `usb-frida://ios` from Frida's own transport.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial; omit in remote or Gadget mode."},
                "remoteHost": {"type": "string", "description": "Remote frida-server or gadget host:port; overrides the saved connection."},
                "token": {"type": "string", "description": "Bearer token the remote server requires; a secret, never echoed."},
                "isGadget": {"type": "boolean", "default": false, "description": "Read a frida-gadget endpoint instead of a frida-server."},
                "remotePath": {"type": "string", "description": "Remote path to inspect; omit to use /data/local/tmp/frida-server and auto-discover the matching on-device frida-server* binary. Ignored in remote mode."},
            },
            "additionalProperties": false,
        }),
        server_status
    ),
    "start_frida_server" => (
        "Push (when needed), verify, and launch `frida-server` on one device, then report the \
         running state. With no `localPath` the matching binary already on the device is used \
         first — omitting `remotePath` auto-discovers it among the on-device `frida-server*` \
         binaries; if none matches the desktop CLI, a verified artifact in the cache is pushed \
         instead (never downloaded here). `forceRestart` replaces a server that is already \
         running and matching. Requires root.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string"},
                "localPath": {"type": "string", "description": "Local frida-server artifact to push."},
                "remotePath": {"type": "string", "description": "Remote destination; omit to use /data/local/tmp/frida-server and auto-discover a matching on-device frida-server* binary."},
                "forceRestart": {"type": "boolean", "default": false},
            },
            "required": ["serial"],
            "additionalProperties": false,
        }),
        start_server
    ),
    "stop_frida_server" => (
        "Stop every `frida-server` process on one device. Idempotent: a device with no server \
         running reports `wasRunning: false` rather than failing.",
        json!({
            "type": "object",
            "properties": {"serial": {"type": "string"}},
            "required": ["serial"],
            "additionalProperties": false,
        }),
        stop_server
    ),
    "run_preflight" => (
        "Run the seven pre-flight checks for one device in order: device, root, ABI, CLI, \
         server binary, server, and (when a target is given) target. Reports `ready`, every \
         check with its status, and the one action that fixes each failure. The run never \
         changes the device. Name either a `serial` or a `remoteHost`; in remote mode the \
         checks that need an `adb` channel describe the endpoint instead of a device. With \
         `isGadget` the endpoint is a frida-gadget, which needs no root, no ABI probe, and no \
         server binary; a USB iPhone is recognised from the device list and checked over \
         Frida's own transport.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string", "description": "Device serial; omit in remote or Gadget mode."},
                "remoteHost": {"type": "string", "description": "Remote frida-server or gadget host:port; overrides the saved connection."},
                "token": {"type": "string", "description": "Bearer token the remote server requires; a secret, never echoed."},
                "isGadget": {"type": "boolean", "default": false, "description": "Check a frida-gadget endpoint instead of a frida-server."},
                "mode": {"type": "string", "enum": ["attach", "spawn"]},
                "targetKind": {"type": "string", "enum": ["pid", "package", "name"]},
                "target": {"type": "string"},
                "serverPath": {"type": "string", "description": "Remote frida-server path to verify."},
            },
            "additionalProperties": false,
        }),
        run_preflight
    ),
    "repair_preflight" => (
        "Repair one failed pre-flight check by id (`device`, `root`, `abi`, `cli`, \
         `server_binary`, `server`, `target`) and re-run the whole report. A server-binary or \
         server failure installs the matching artifact and restarts the server; the other ids \
         are re-checked. `serverDigest` is the published SHA-256 of the artifact to fetch.",
        json!({
            "type": "object",
            "properties": {
                "checkId": {"type": "string", "description": "The check id reported by run_preflight."},
                "serial": {"type": "string", "description": "Device serial; omit in remote or Gadget mode."},
                "remoteHost": {"type": "string", "description": "Remote frida-server or gadget host:port; overrides the saved connection."},
                "token": {"type": "string", "description": "Bearer token the remote server requires; a secret, never echoed."},
                "isGadget": {"type": "boolean", "default": false, "description": "Repair a frida-gadget endpoint instead of a frida-server."},
                "mode": {"type": "string", "enum": ["attach", "spawn"]},
                "targetKind": {"type": "string", "enum": ["pid", "package", "name"]},
                "target": {"type": "string"},
                "serverPath": {"type": "string"},
                "serverDigest": {"type": "string", "description": "Published SHA-256 of the artifact to install."},
            },
            "required": ["checkId"],
            "additionalProperties": false,
        }),
        repair_preflight
    ),
    "run_diagnostic_operation" => (
        "Run one of the eighteen allowlisted Ctrl+K diagnostic operations and return its \
         redacted lines and one-line summary. `operationId` is one of device-abi, \
         android-version, root-check, toolchain-report, frida-server-pid, frida-server-user, \
         frida-server-path, frida-server-version, frida-compat-report, frida-server-start, \
         frida-server-stop, frida-server-log, frida-logcat, adb-forward-frida, frida-devices, \
         frida-smoke-usb, frida-processes, frida-apps. Pass `serial` for the operations that \
         need a device; a device-bound operation without one is refused, and an unknown id is \
         refused with the list of ids it should have named.",
        json!({
            "type": "object",
            "properties": {
                "operationId": {"type": "string", "enum": operation_ids()},
                "serial": {"type": "string"},
            },
            "required": ["operationId"],
            "additionalProperties": false,
        }),
        run_operation
    ),
    "read_app_logs" => (
        "Read this application's bounded, redacted log ring (not the device's logcat). \
         `sinceSeq` returns only newer lines; `limit` keeps the newest N (default 100, max \
         500); `level` keeps one severity (`debug`, `info`, `warn`, `error`). `source` keeps \
         the lines one module produced (`adb`, `frida`, `frida:<sessionId>`, `mcp`, `storage`, \
         …); `sessionId` keeps the lines about one session; `query` keeps lines mentioning a \
         case-insensitive substring. The answer carries `nextSeq` to pass as `sinceSeq` on the \
         next call.",
        json!({
            "type": "object",
            "properties": {
                "sinceSeq": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100},
                "level": {"type": "string", "enum": ["debug", "info", "warn", "error"]},
                "source": {"type": "string", "description": "Case-insensitive prefix or substring of the producing module, e.g. frida or adb."},
                "sessionId": {"type": "string", "description": "Keep lines whose source is frida:<sessionId> or whose message mentions it."},
                "query": {"type": "string", "description": "Case-insensitive substring of the message."},
            },
            "additionalProperties": false,
        }),
        read_app_logs
    ),
    "collect_crash_evidence" => (
        "Collect the crash artifacts the device still has after a failed run: the crash logcat \
         buffer, the AndroidRuntime/DEBUG/libc runtime buffer, the system dropbox crash \
         report, and the app's own crash files under its private directory. Every collected \
         line is redacted through the diagnostics scrubber before it is returned. Best effort: \
         a source the device denies is simply empty, not an error. Call it when start_session \
         or run_and_collect_logs reports a failure and you need to know why the process died.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string"},
                "package": {"type": "string", "description": "Android package whose private crash directory is inspected."},
            },
            "required": ["serial"],
            "additionalProperties": false,
        }),
        collect_crash
    ),
    "inspect_apk_protections" => (
        "Survey an installed APK for known packers and anti-analysis products (360 Jiagu, \
         Bangcle, Tencent Legu, DexGuard, …): the vendor, its category, the APK entries that \
         matched, the risk level, and what hook strategy actually works against it. \
         `safeToHookAppClasses` is false when a packer or dex-protector hides the app's \
         classes, in which case `Java.use` on them fails until the real loader has run. \
         Read-only: pm path, unzip -l, ls. Run it before writing a Java hook for an app that \
         may be hardened.",
        json!({
            "type": "object",
            "properties": {
                "serial": {"type": "string"},
                "package": {"type": "string"},
            },
            "required": ["serial", "package"],
            "additionalProperties": false,
        }),
        inspect_protections
    ),
}

/// `list_devices`.
fn list_devices<'a>(shared: &'a Shared, _arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let devices = shared.deps().adb.devices().await?;

        ok(json!({"devices": encode(&devices), "count": devices.len()}))
    })
}

/// `list_processes`.
fn list_processes<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let connection = connection(shared, arguments);
        let serial = serial_argument(arguments, &connection)?;
        let limit = bounded(arguments, "limit", 100, 1000);
        let query = optional_str(arguments, "query");

        let processes = match connection.remote_host.as_deref() {
            Some(host) => {
                deps.adb
                    .frida_processes(None, Some(host), connection.token.as_deref())
                    .await?
            }
            None => {
                let device = serial.as_deref().unwrap_or_default();
                // A USB iPhone has no `adb` channel: `ps` does not exist there, and
                // `frida-ps -D` is the only list that does.
                if deps.adb.is_ios_serial(device) {
                    deps.adb.frida_processes(Some(device), None, None).await?
                } else {
                    deps.adb.processes(device).await?
                }
            }
        };
        let total = processes.len();
        let matching: Vec<&crate::core::adb::ProcessInfo> = processes
            .iter()
            .filter(|process| match &query {
                None => true,
                Some(query) => {
                    matches_query(&process.name, query)
                        || process.pid.to_string().contains(query.as_str())
                }
            })
            .take(limit)
            .collect();

        ok(json!({
            "serial": connection_label(serial, &connection),
            "remoteHost": connection.remote_host,
            "total": total,
            "returned": matching.len(),
            "processes": encoding(&matching),
        }))
    })
}

/// `list_apps`.
fn list_apps<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let connection = connection(shared, arguments);
        let serial = serial_argument(arguments, &connection)?;
        let include_system = flag(arguments, "includeSystem", false);
        let limit = bounded(arguments, "limit", 100, 1000);
        let query = optional_str(arguments, "query");
        let label = connection_label(serial.clone(), &connection);

        let apps = match connection.remote_host.as_deref() {
            Some(host) => {
                deps.adb
                    .frida_apps(
                        None,
                        Some(host),
                        connection.token.as_deref(),
                        include_system,
                    )
                    .await?
            }
            None => {
                let device = serial.as_deref().unwrap_or_default();
                if deps.adb.is_ios_serial(device) {
                    deps.adb
                        .frida_apps(Some(device), None, None, include_system)
                        .await?
                } else {
                    deps.adb.apps(device, include_system).await?
                }
            }
        };
        let total = apps.len();
        let matching: Vec<&crate::core::adb::AppEntry> = apps
            .iter()
            .filter(|app| match &query {
                None => true,
                Some(query) => {
                    matches_query(&app.package, query) || matches_query(&app.name, query)
                }
            })
            .take(limit)
            .collect();

        ok(json!({
            "serial": label,
            "remoteHost": connection.remote_host,
            "includeSystem": include_system,
            "total": total,
            "returned": matching.len(),
            "apps": encoding(&matching),
        }))
    })
}

/// `get_server_status`.
fn server_status<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let connection = connection(shared, arguments);
        let serial = serial_argument(arguments, &connection)?;
        let remote = optional_str(arguments, "remotePath");

        let status = match connection.remote_host.as_deref() {
            Some(host) if connection.is_gadget => {
                deps.adb
                    .gadget_server_status(host, connection.token.as_deref())
                    .await?
            }
            Some(host) => {
                deps.adb
                    .remote_server_status(host, connection.token.as_deref())
                    .await?
            }
            None => {
                let device = serial.as_deref().unwrap_or_default();
                if deps.adb.is_ios_serial(device) {
                    deps.adb.usb_frida_server_status(device).await?
                } else {
                    deps.adb.server_status(device, remote.as_deref()).await?
                }
            }
        };

        ok(encode(&status))
    })
}

/// `start_frida_server`.
fn start_server<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let serial = require_str(arguments, "serial")?;
        let local = optional_str(arguments, "localPath");
        let has_local = local.is_some();

        let mut start = ServerStartRequest::new(serial);
        if let Some(path) = local {
            start = start.with_local_path(path);
        }
        if let Some(path) = optional_str(arguments, "remotePath") {
            start = start.with_remote_path(path);
        }
        if flag(arguments, "forceRestart", false) {
            start = start.with_force_restart();
        }

        match deps.adb.server_start(start.clone()).await {
            Ok(status) => ok(encode(&status)),
            Err(error)
                if !has_local
                    && matches!(
                        error.code,
                        ErrorCode::ServerNotRunning | ErrorCode::ServerVersionMismatch
                    ) =>
            {
                // The device has no usable binary, but the single-ABI cache may
                // already hold the one this CLI version needs. Pushing that copy is
                // what the Start button does, and an agent must not get a different
                // answer just because it is not a button.
                match cached_server(deps, serial).await {
                    Some(cached) => ok(encode(
                        &deps.adb.server_start(start.with_local_path(cached)).await?,
                    )),
                    None => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    })
}

/// The verified cache artifact for `(cli version, device ABI)`, when one exists.
///
/// Never downloads: [`ServerCache::ensure`](crate::core::toolchain::ServerCache)
/// re-verifies a stored artifact and refuses when there is none.
async fn cached_server(deps: &McpDeps, serial: &str) -> Option<PathBuf> {
    let version = deps
        .toolchain
        .resolve(Tool::Frida)
        .ok()?
        .version
        .raw()
        .to_owned();
    let device_abi = deps.adb.probe_abi(serial).await.ok()?;
    let abi = Abi::normalize(&device_abi).ok()?;
    if !deps
        .toolchain
        .server()
        .path_for(&version, abi)
        .ok()?
        .is_file()
    {
        return None;
    }

    let request = ServerRequest::new(version, device_abi, "mcp-server-cache");
    let toolchain = std::sync::Arc::clone(&deps.toolchain);
    let artifact = tokio::task::spawn_blocking(move || toolchain.server().ensure(&request))
        .await
        .ok()?
        .ok()?;

    Some(artifact.path)
}

/// `stop_frida_server`.
fn stop_server<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let serial = require_str(arguments, "serial")?;

        let stopped = shared.deps().adb.server_stop(serial).await?;

        ok(encode(&stopped))
    })
}

/// `run_preflight`.
fn run_preflight<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let context = context(shared, arguments)?;
        let report = shared.deps().preflight.run(&context).await;

        ok(encode(&report))
    })
}

/// `repair_preflight`.
fn repair_preflight<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let requested = require_str(arguments, "checkId")?;
        let check = CheckId::parse(requested).ok_or_else(|| {
            params_error(&format!(
                "checkId must be one of: {}",
                CheckId::ALL
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<&str>>()
                    .join(", ")
            ))
        })?;
        let context = context(shared, arguments)?;

        let report = shared.deps().preflight.repair(check, &context).await?;

        ok(encode(&report))
    })
}

/// `run_diagnostic_operation`.
fn run_operation<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let id = require_str(arguments, "operationId")?;
        let serial = optional_str(arguments, "serial");

        let output = shared.deps().operations.run(id, serial.as_deref()).await?;

        ok(encode(&output))
    })
}

/// `read_app_logs`.
fn read_app_logs<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let since = arguments.get("sinceSeq").and_then(Value::as_u64);
        let limit = bounded(arguments, "limit", 100, 500);
        let level = match optional_str(arguments, "level") {
            Some(raw) => Some(log_level(&raw)?),
            None => None,
        };
        let source = optional_str(arguments, "source");
        let session = optional_str(arguments, "sessionId");
        let query = optional_str(arguments, "query");

        let mut entries: Vec<crate::core::diagnostics::LogEntry> = shared
            .deps()
            .diagnostics
            .logs()
            .entries(since)
            .into_iter()
            .filter(|entry| level.map_or(true, |level| entry.level == level))
            .filter(|entry| {
                source
                    .as_deref()
                    .map_or(true, |source| matches_query(&entry.source, source))
            })
            .filter(|entry| match &session {
                None => true,
                Some(id) => {
                    entry.source.eq_ignore_ascii_case(&format!("frida:{id}"))
                        || entry.message.contains(id.as_str())
                }
            })
            .filter(|entry| {
                query
                    .as_deref()
                    .map_or(true, |query| matches_query(&entry.message, query))
            })
            .collect();
        let matched = entries.len();
        if matched > limit {
            entries.drain(..matched - limit);
        }
        let next_seq = entries
            .last()
            .map_or(since.unwrap_or_default(), |entry| entry.seq);

        ok(json!({
            "entries": encoding(&entries),
            "returned": entries.len(),
            "matched": matched,
            "truncated": matched > entries.len(),
            "nextSeq": next_seq,
        }))
    })
}

/// `collect_crash_evidence`.
fn collect_crash<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let serial = require_str(arguments, "serial")?;
        let package = optional_str(arguments, "package");

        let evidence = deps
            .adb
            .collect_crash_evidence(serial, package.as_deref())
            .await?;

        ok(redacted_crash_evidence(deps, &evidence))
    })
}

/// `inspect_apk_protections`.
fn inspect_protections<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let serial = require_str(arguments, "serial")?;
        let package = require_str(arguments, "package")?;

        let report = shared
            .deps()
            .adb
            .inspect_apk_protections(serial, package)
            .await?;

        ok(encode(&report))
    })
}

/// Crash evidence with every collected line redacted through the log ring.
///
/// The identifiers stay as they are — the caller asked about *this* device and
/// package, and a redacted serial would make the answer unmatchable — while the
/// free-text lines the device produced go through the one scrubber the whole app
/// uses.
pub(super) fn redacted_crash_evidence(deps: &McpDeps, evidence: &CrashEvidence) -> Value {
    let mut value = encode(evidence);
    let Some(fields) = value.as_object_mut() else {
        return value;
    };

    for key in ["crashLogcat", "runtimeLogcat", "dropbox"] {
        scrub_lines(deps, fields.get_mut(key));
    }
    if let Some(logs) = fields.get_mut("appCrashLogs").and_then(Value::as_array_mut) {
        for file in logs {
            scrub_lines(deps, file.get_mut("lines"));
        }
    }
    if let Some(Value::String(summary)) = fields.get_mut("summary") {
        *summary = deps.diagnostics.scrub(summary);
    }

    value
}

/// Redacts one array of lines in place.
fn scrub_lines(deps: &McpDeps, value: Option<&mut Value>) {
    let Some(Value::Array(lines)) = value else {
        return;
    };

    for line in lines.iter_mut() {
        if let Value::String(text) = line {
            *text = deps.diagnostics.scrub(text);
        }
    }
}

/// The eighteen operation ids, for the schema enum.
fn operation_ids() -> Vec<&'static str> {
    OperationId::ALL.iter().map(|id| id.as_str()).collect()
}

/// The pre-flight context a call describes.
fn context(shared: &Shared, arguments: &Value) -> Result<PreflightContext, AppError> {
    let connection = connection(shared, arguments);
    let serial = serial_argument(arguments, &connection)?;
    let mut context = PreflightContext::new(serial.as_deref().unwrap_or_default())
        .with_target_version(&shared.deps().frida_target_version);

    // A USB iPhone has no `adb` channel, and a scan already cached which serials
    // are iOS; saying so here skips every Android probe instead of failing them.
    if let Some(device) = serial.as_deref() {
        if shared.deps().adb.is_ios_serial(device) {
            context = context.with_platform(DevicePlatform::Ios);
        }
    }
    if connection.is_gadget {
        context = context.with_gadget(true);
    }
    if let Some(host) = connection.remote_host {
        context = context.with_remote_host(host);
    }
    if let Some(token) = connection.token {
        context = context.with_token(token);
    }

    if let Some(mode) = optional_str(arguments, "mode") {
        context = context.with_mode(InjectionMode::parse(&mode));
    }
    if let Some(target) = optional_str(arguments, "target") {
        let kind = optional_str(arguments, "targetKind")
            .map(|kind| PreflightTargetKind::parse(&kind))
            .unwrap_or(PreflightTargetKind::Name);
        context = context.with_target(Target::new(kind, target));
    }
    if let Some(path) = optional_str(arguments, "serverPath") {
        context = context.with_server_path(path);
    }
    if let Some(digest) = optional_str(arguments, "serverDigest") {
        context = context.with_server_digest(digest);
    }

    Ok(context)
}

/// One severity by wire name.
fn log_level(raw: &str) -> Result<LogLevel, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "debug" => Ok(LogLevel::Debug),
        "info" => Ok(LogLevel::Info),
        "warn" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        other => Err(params_error(&format!(
            "level must be one of debug, info, warn, error, not \"{other}\""
        ))),
    }
}

/// Serialises borrowed records into a JSON array.
fn encoding<T: serde::Serialize>(values: &[T]) -> Value {
    serde_json::to_value(values).unwrap_or_else(|_| Value::Array(Vec::new()))
}
