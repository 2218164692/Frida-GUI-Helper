//! Run profiles: the last configuration, saved atomically and run again in one
//! click (docs/ARCHITECTURE.md §4.8).
//!
//! Each command is one call onto the store. The store owns validation, ordering,
//! and the atomic write; a command only names the record.

use tauri::State;

use crate::core::storage::{Profile, ProfileSaveRequest};
use crate::error::AppError;
use crate::state::AppState;

use super::dto;
use super::required;

/// Every saved profile.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn profile_list(state: State<'_, AppState>) -> Result<Vec<Profile>, AppError> {
    Ok(state.storage.profiles().list())
}

/// One profile by id.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id, and
/// [`crate::error::ErrorCode::StorageCorrupt`] when the record is unreadable.
#[tauri::command]
pub fn profile_get(
    state: State<'_, AppState>,
    request: dto::RecordIdRequest,
) -> Result<Profile, AppError> {
    state.storage.profiles().get(required(&request.id, "id")?)
}

/// Creates or replaces one profile.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank name, and the storage
/// failures of a write.
#[tauri::command]
pub fn profile_save(
    state: State<'_, AppState>,
    request: ProfileSaveRequest,
) -> Result<Profile, AppError> {
    required(&request.name, "name")?;

    state.storage.profiles().save(request)
}

/// Deletes one profile. An unknown id is not an error: it is already gone.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id, and the storage
/// failures of a write.
#[tauri::command]
pub fn profile_delete(
    state: State<'_, AppState>,
    request: dto::RecordIdRequest,
) -> Result<(), AppError> {
    state
        .storage
        .profiles()
        .delete(required(&request.id, "id")?)
}

/// The profile that ran most recently, or `null` before the first run.
///
/// # Errors
///
/// [`crate::error::ErrorCode::StorageCorrupt`] when the document is unreadable.
#[tauri::command]
pub fn profile_last(state: State<'_, AppState>) -> Result<Option<Profile>, AppError> {
    state.storage.profiles().last()
}

/// Records that one profile was run just now.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank or unknown id, and the
/// storage failures of a write.
#[tauri::command]
pub fn profile_mark_run(
    state: State<'_, AppState>,
    request: dto::RecordIdRequest,
) -> Result<Profile, AppError> {
    state
        .storage
        .profiles()
        .mark_run(required(&request.id, "id")?)
}

#[cfg(test)]
mod tests;
