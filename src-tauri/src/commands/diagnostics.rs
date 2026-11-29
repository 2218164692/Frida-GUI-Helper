//! Diagnostics: the classifier, the redacted support bundle, the log ring, and
//! the palette's one operation command.
//!
//! `diagnostics_classify` is pure, so the terminal can explain a line it is about
//! to show. `diagnostics_bundle` redacts before it writes and fails closed when
//! the destination is unusable. `log_list` returns the same ring the live
//! `app:log` events come from, which is why a reconnect never loses history
//! (docs/ARCHITECTURE.md §4.7). `diagnostics_run_operation` is the single seam
//! behind the eighteen Ctrl+K shortcuts, and it is transport only: the allowlist,
//! the composition, and the redaction belong to [`crate::core::operations`].

use tauri::State;

use crate::core::diagnostics::{BundleOutcome, DiagnosticFinding, LogEntry};
use crate::core::operations::OperationOutput;
use crate::error::AppError;
use crate::state::AppState;

use super::dto;
use super::{blocking, required};

/// Matches one source line against the rule table.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank message: there is
/// nothing to classify, and an empty match would be a false recovery offer.
#[tauri::command]
pub fn diagnostics_classify(
    request: dto::ClassifyRequest,
) -> Result<Option<DiagnosticFinding>, AppError> {
    let message = required(&request.message, "message")?;

    Ok(crate::core::diagnostics::classify(&request.source, message))
}

/// Writes the redacted support archive the user exports.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank or nameless destination,
/// and [`crate::error::ErrorCode::StorageIo`] when the archive cannot be written.
#[tauri::command]
pub async fn diagnostics_bundle(
    state: State<'_, AppState>,
    request: dto::BundleCommandRequest,
) -> Result<BundleOutcome, AppError> {
    let mut bundle = request.into_request()?;
    if let Some(serial) = bundle
        .device
        .as_ref()
        .map(|device| device.serial.trim().to_owned())
        .filter(|serial| !serial.is_empty())
    {
        state.diagnostics.register_secret(serial.clone());
        bundle.secrets.push(serial);
    }

    let diagnostics = state.diagnostics.clone();
    blocking(move || diagnostics.bundle(bundle)).await
}

/// Retained application log lines, oldest first.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn log_list(
    state: State<'_, AppState>,
    request: dto::LogListRequest,
) -> Result<Vec<LogEntry>, AppError> {
    Ok(state.logs().entries(request.after_seq))
}

/// Drops every retained line. Sequence numbers keep increasing, so a listener
/// that asks for "everything after N" never misses a line that arrives after the
/// clear.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn log_clear(state: State<'_, AppState>) -> Result<(), AppError> {
    state.logs().clear();

    Ok(())
}

/// Runs one allowlisted Ctrl+K palette operation.
///
/// The eighteen ids, the dispatch, and the redaction live in
/// [`crate::core::operations`]; this is transport only. Nothing the caller sends
/// becomes a command line: the id selects a compiled-in call, and the serial
/// travels as `adb -s`.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for an id outside the allowlist or a
/// device-bound operation with no serial. A device or CLI failure is reported as
/// `ok: false` inside the output, with its redacted cause in `lines`.
#[tauri::command]
pub async fn diagnostics_run_operation(
    state: State<'_, AppState>,
    request: dto::OperationRequest,
) -> Result<OperationOutput, AppError> {
    state
        .operations
        .run(&request.id, request.serial.as_deref())
        .await
}

#[cfg(test)]
mod tests;
