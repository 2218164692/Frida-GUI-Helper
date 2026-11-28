//! Pre-flight: the seven checks, and the one repair that touches the device.
//!
//! A run never changes the device; a repair installs the matching server and
//! restarts it, then reports afresh (docs/ARCHITECTURE.md §4.5). The report is
//! returned as evidence, not as a boolean, so the UI can explain the failure it
//! found and offer the recovery the engine already chose.

use tauri::State;

use crate::core::preflight::{CheckId, PreflightReport};
use crate::error::AppError;
use crate::state::AppState;

use super::dto;

/// Runs every check, in order, against one device.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial or an unknown
/// target kind. A failed check is a report, not an error.
#[tauri::command]
pub async fn preflight_run(
    state: State<'_, AppState>,
    request: dto::PreflightRequest,
) -> Result<PreflightReport, AppError> {
    let context = request.into_context()?;

    Ok(state.preflight.run(&context).await)
}

/// Repairs one failed check and returns the fresh report.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for an unknown check id or target
/// kind, [`crate::error::ErrorCode::ChecksumMismatch`] when no verified artifact
/// can be fetched, and the push/launch failures of the repair itself.
#[tauri::command]
pub async fn preflight_repair(
    state: State<'_, AppState>,
    request: dto::PreflightRepairRequest,
) -> Result<PreflightReport, AppError> {
    let check = CheckId::parse(&request.check_id).ok_or_else(|| {
        AppError::new(
            crate::error::ErrorCode::ParamsInvalid,
            format!("Unknown pre-flight check: {}", request.check_id.trim()),
        )
    })?;
    let context = request.context.into_context()?;

    state.preflight.repair(check, &context).await
}

#[cfg(test)]
mod tests;
