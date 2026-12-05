//! Online updates: ask GitHub for the newest release, and install it verified.
//!
//! Both bodies are one delegation onto [`crate::core::updater`], because the
//! policy that makes an update safe — two allowlisted origins, a digest fetched
//! before a byte is downloaded, a bounded transfer — lives there and must not be
//! reachable in a second, weaker form from the transport layer
//! (docs/ARCHITECTURE.md §4.12).
//!
//! Both run on a blocking task: a metadata read can take seconds and an
//! installer up to 50 MiB, which would stall every other command and the event
//! bridge if it ran on an async worker.

use std::sync::Arc;

use tauri::State;

use crate::core::updater::{UpdateCheckResult, UpdateInstallOutcome, UpdateInstallRequest};
use crate::error::AppError;
use crate::state::AppState;

use super::blocking;

/// Asks the release feed what the newest version is and compares it with this
/// build.
///
/// # Errors
///
/// [`crate::error::ErrorCode::DownloadFailed`] when the feed is unreachable or
/// unreadable, and when a newer release carries no verifiable Windows installer.
#[tauri::command]
pub async fn update_check(state: State<'_, AppState>) -> Result<UpdateCheckResult, AppError> {
    let updater = Arc::clone(&state.updater);

    blocking(move || updater.check(env!("CARGO_PKG_VERSION"))).await
}

/// Downloads, verifies against the release's `SHA256SUMS`, and launches one
/// installer.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a URL outside this project's
/// release assets, [`crate::error::ErrorCode::ChecksumMismatch`] when the digest
/// is missing or wrong, and [`crate::error::ErrorCode::DownloadFailed`] when the
/// transfer fails or exceeds its size bound.
#[tauri::command]
pub async fn update_install(
    state: State<'_, AppState>,
    request: UpdateInstallRequest,
) -> Result<UpdateInstallOutcome, AppError> {
    let updater = Arc::clone(&state.updater);

    blocking(move || updater.install(&request)).await
}

#[cfg(test)]
mod tests;
