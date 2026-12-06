//! The session engine: start, stop, restart, list, and retained output.
//!
//! Each command carries one session id, and the engine keys everything — history,
//! events, temp scripts — on it (docs/ARCHITECTURE.md §4.4). `session_logs`
//! exists so a terminal tab can merge history with live events without trusting
//! that it saw every event.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tauri::State;

use crate::core::frida::{
    default_log_dir, resolve_cli_output_args, LogExportOutcome, RestartOverrides, SessionId,
    SessionInfo, SessionLogEntry,
};
use crate::core::storage::LogSaveMode;
use crate::error::AppError;
use crate::state::AppState;

use super::dto;
use super::{blocking, required, resolve_connection};

/// The shortest wait a script call may be given.
const MIN_CALL_TIMEOUT_MS: u64 = 500;

/// The longest wait an `rpc` or `eval` call may be given.
const MAX_CALL_TIMEOUT_MS: u64 = 60_000;

/// The longest wait listing the exports may be given.
const MAX_EXPORTS_TIMEOUT_MS: u64 = 30_000;

/// Default waits, chosen so a slow device answers but the UI cannot hang.
const DEFAULT_CALL_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_EXPORTS_TIMEOUT_MS: u64 = 5_000;

/// Starts one session and returns the snapshot published the moment it spawned.
///
/// The connection is resolved before the request is converted: a saved remote
/// mode supplies the endpoint and the token, and any token the request carries is
/// registered as a secret before a process exists that could quote it.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank target or script (and
/// for a blank serial when the request is neither remote nor a Gadget),
/// [`crate::error::ErrorCode::TargetNotFound`] for an impossible target, and the
/// toolchain or IO failures of the engine.
#[tauri::command]
pub async fn session_start(
    state: State<'_, AppState>,
    request: dto::SessionStartRequest,
) -> Result<SessionInfo, AppError> {
    let connection = resolve_connection(
        &state,
        request.remote_host.as_deref(),
        request.token.as_deref(),
    );
    let logging = state.settings().logging;
    let log_dir = default_log_dir(state.platform.as_ref(), &logging)?;
    let mut start = request.into_request(connection)?;

    // A relative `-o` belongs in the directory the user configured, not in
    // whatever working directory the shell happened to be launched from.
    resolve_cli_output_args(&mut start.extra_args, &log_dir);

    if logging.mode != LogSaveMode::Off {
        start.log_file = Some(log_dir);
        start.max_log_file_bytes = logging.max_file_bytes();
    }

    state.frida.start(start).await
}

/// Stops one session and waits for its complete teardown.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id, and
/// [`crate::error::ErrorCode::SessionNotFound`] for an unknown one.
#[tauri::command]
pub async fn session_stop(
    state: State<'_, AppState>,
    request: dto::SessionIdRequest,
) -> Result<SessionInfo, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);

    state.frida.stop(&id).await
}

/// Re-runs one session, after its process is gone.
///
/// A bare `{ sessionId }` re-runs the original request verbatim. Any override —
/// a new script, name, values, or flags — is a deliberate change, and the engine
/// applies exactly the fields the caller sent.
///
/// # Errors
///
/// As [`session_stop`], plus [`crate::error::ErrorCode::SpawnTimeout`] when the
/// previous process did not confirm its teardown in time.
#[tauri::command]
pub async fn session_restart(
    state: State<'_, AppState>,
    request: dto::SessionRestartRequest,
) -> Result<SessionInfo, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);
    let overrides = RestartOverrides {
        script_source: request.script_source,
        script_name: request.script_name,
        values: request.values,
        extra_args: request.extra_args,
        ..RestartOverrides::default()
    };

    if overrides == RestartOverrides::default() {
        state.frida.restart(&id).await
    } else {
        state.frida.restart_with_overrides(&id, overrides).await
    }
}

/// Every known session, newest first.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn session_list(state: State<'_, AppState>) -> Result<Vec<SessionInfo>, AppError> {
    Ok(state.frida.list())
}

/// Retained output for one session, optionally only newer than `afterSeq`.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id, and
/// [`crate::error::ErrorCode::SessionNotFound`] for an unknown one.
#[tauri::command]
pub fn session_logs(
    state: State<'_, AppState>,
    request: dto::SessionLogsRequest,
) -> Result<Vec<SessionLogEntry>, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);

    state.frida.logs(&id, request.after_seq)
}

/// Calls one export a live script declares through `rpc.exports`.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id or method,
/// [`crate::error::ErrorCode::SessionNotFound`] for an unknown one, an error
/// explaining that the session runs on the CLI runner when it has no RPC surface,
/// the script's own failure, and [`crate::error::ErrorCode::SpawnTimeout`] when
/// the answer did not arrive in time.
#[tauri::command]
pub async fn session_call_rpc(
    state: State<'_, AppState>,
    request: dto::SessionCallRpcRequest,
) -> Result<serde_json::Value, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);
    required(&request.method, "method")?;
    let timeout = call_timeout(
        request.timeout_ms,
        MAX_CALL_TIMEOUT_MS,
        DEFAULT_CALL_TIMEOUT_MS,
    );

    state
        .frida
        .call_rpc(&id, request.method.trim(), request.args, timeout)
        .await
}

/// Evaluates JavaScript in the live script's own realm.
///
/// # Errors
///
/// As [`session_call_rpc`].
#[tauri::command]
pub async fn session_eval(
    state: State<'_, AppState>,
    request: dto::SessionEvalRequest,
) -> Result<serde_json::Value, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);
    required(&request.code, "code")?;
    let timeout = call_timeout(
        request.timeout_ms,
        MAX_CALL_TIMEOUT_MS,
        DEFAULT_CALL_TIMEOUT_MS,
    );

    state
        .frida
        .eval_in_session(&id, &request.code, timeout)
        .await
}

/// Lists the exports the live script declares, internal helpers excluded.
///
/// # Errors
///
/// As [`session_call_rpc`].
#[tauri::command]
pub async fn session_rpc_exports(
    state: State<'_, AppState>,
    request: dto::SessionRpcExportsRequest,
) -> Result<Vec<String>, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);
    let timeout = call_timeout(
        request.timeout_ms,
        MAX_EXPORTS_TIMEOUT_MS,
        DEFAULT_EXPORTS_TIMEOUT_MS,
    );

    state.frida.list_rpc_exports(&id, timeout).await
}

/// Exports one session's complete output to a file.
///
/// A session that was writing a log file exports that whole file, so the answer
/// carries every line the run produced rather than the bounded window the ring
/// retains. A blank destination picks one in the configured log directory.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id or a destination with
/// no directory, [`crate::error::ErrorCode::SessionNotFound`] for an unknown one,
/// and [`crate::error::ErrorCode::StorageIo`] when the file cannot be written.
#[tauri::command]
pub async fn session_export_logs(
    state: State<'_, AppState>,
    request: dto::SessionExportLogsRequest,
) -> Result<LogExportOutcome, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);
    let destination = request
        .destination
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let log_dir = default_log_dir(state.platform.as_ref(), &state.settings().logging)?;
    let frida = Arc::clone(&state.frida);

    blocking(move || frida.export_logs_or_default(&id, destination.as_deref(), &log_dir)).await
}

/// One wait, clamped so a malformed request cannot hang or busy-poll a call.
fn call_timeout(requested: Option<u64>, max: u64, default: u64) -> Duration {
    Duration::from_millis(
        requested
            .unwrap_or(default)
            .clamp(MIN_CALL_TIMEOUT_MS, max.max(MIN_CALL_TIMEOUT_MS)),
    )
}

#[cfg(test)]
mod tests;
