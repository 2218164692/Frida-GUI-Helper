//! The session engine: start, stop, restart, list, and retained output.
//!
//! Each command carries one session id, and the engine keys everything — history,
//! events, temp scripts — on it (docs/ARCHITECTURE.md §4.4). `session_logs`
//! exists so a terminal tab can merge history with live events without trusting
//! that it saw every event.

use tauri::State;

use crate::core::frida::{SessionId, SessionInfo, SessionLogEntry};
use crate::error::AppError;
use crate::state::AppState;

use super::dto;
use super::required;
use super::resolve_connection;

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

    state.frida.start(request.into_request(connection)?).await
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

/// Re-runs the original request of one session, after its process is gone.
///
/// # Errors
///
/// As [`session_stop`], plus [`crate::error::ErrorCode::SpawnTimeout`] when the
/// previous process did not confirm its teardown in time.
#[tauri::command]
pub async fn session_restart(
    state: State<'_, AppState>,
    request: dto::SessionIdRequest,
) -> Result<SessionInfo, AppError> {
    let id = SessionId::from(required(&request.session_id, "sessionId")?);

    state.frida.restart(&id).await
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

#[cfg(test)]
mod tests;
