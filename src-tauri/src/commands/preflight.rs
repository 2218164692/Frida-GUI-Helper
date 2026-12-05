//! Pre-flight: the seven checks, and the one repair that touches the device.
//!
//! A run never changes the device; a repair installs the matching server and
//! restarts it, then reports afresh (docs/ARCHITECTURE.md §4.5). The report is
//! returned as evidence, not as a boolean, so the UI can explain the failure it
//! found and offer the recovery the engine already chose.
//!
//! A remote run has no `adb` channel at all: the context carries the endpoint and
//! its token, and the checks that need a device become statements about the
//! endpoint instead of probes.

use tauri::State;

use crate::core::preflight::{CheckId, PreflightReport};
use crate::error::AppError;
use crate::state::AppState;

use super::dto;
use super::resolve_connection;

/// Runs every check, in order, against one device or one remote endpoint.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial when the request
/// is not remote, or an unknown target kind. A failed check is a report, not an
/// error.
#[tauri::command]
pub async fn preflight_run(
    state: State<'_, AppState>,
    request: dto::PreflightRequest,
) -> Result<PreflightReport, AppError> {
    let connection = resolve_connection(
        &state,
        request.remote_host.as_deref(),
        request.token.as_deref(),
    );
    let context = request.into_context(connection)?;

    Ok(state.preflight.run(&context).await)
}

/// Repairs one failed check and returns the fresh report.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for an unknown check id, a blank
/// serial on a non-remote context, or an unknown target kind,
/// [`crate::error::ErrorCode::ChecksumMismatch`] when no verified artifact can be
/// fetched, and the push/launch failures of the repair itself.
#[tauri::command]
pub async fn preflight_repair(
    state: State<'_, AppState>,
    request: dto::PreflightRepairRequest,
) -> Result<PreflightReport, AppError> {
    let connection = resolve_connection(
        &state,
        request.context.remote_host.as_deref(),
        request.context.token.as_deref(),
    );
    let check = CheckId::parse(&request.check_id).ok_or_else(|| {
        AppError::new(
            crate::error::ErrorCode::ParamsInvalid,
            format!("Unknown pre-flight check: {}", request.check_id.trim()),
        )
    })?;
    let context = request.context.into_context(connection)?;

    state.preflight.repair(check, &context).await
}

#[cfg(test)]
mod tests;
