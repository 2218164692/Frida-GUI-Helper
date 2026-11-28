//! Application preferences.
//!
//! `settings_save` is the one command whose effect is deliberately wider than its
//! DTO: the resolver reads overrides, mirror, proxy, and managed directory from
//! these values, so the saved settings are applied in the same call — a UI that
//! reports "saved" must not leave the resolver on the old proxy
//! (docs/ARCHITECTURE.md §5.1).

use tauri::State;

use crate::core::storage::Settings;
use crate::error::AppError;
use crate::state::AppState;

/// The preferences in force.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn settings_get(state: State<'_, AppState>) -> Result<Settings, AppError> {
    Ok(state.settings())
}

/// Persists preferences and applies everything the resolver reads.
///
/// # Errors
///
/// [`crate::error::ErrorCode::StorageIo`] when the file cannot be written, and
/// [`crate::error::ErrorCode::DownloadFailed`] when the proxy URL is unusable.
#[tauri::command]
pub fn settings_save(state: State<'_, AppState>, request: Settings) -> Result<Settings, AppError> {
    state.save_settings(&request)
}

#[cfg(test)]
mod tests;
