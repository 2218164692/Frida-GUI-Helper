//! CodeShare: browse, fetch, and trust third-party scripts.
//!
//! A fetched source is reviewed before it runs, and trusted by fingerprint only
//! after review (docs/ARCHITECTURE.md §4.9). The fingerprint comparison lives in
//! the store, so a source that changed since review comes back `changed` instead
//! of silently running.

use tauri::State;

use crate::core::codeshare::{SearchResult, SharedProject};
use crate::core::storage::TrustState;
use crate::error::AppError;
use crate::state::AppState;

use super::dto;
use super::required;

/// Browses or searches the public repository, falling back to its cache.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a query over 120 characters or a
/// page outside 1–500, and
/// [`crate::error::ErrorCode::CodeshareUnreachable`] when the request and the
/// cache both fail.
#[tauri::command]
pub async fn codeshare_search(
    state: State<'_, AppState>,
    request: dto::CodeshareSearchRequest,
) -> Result<SearchResult, AppError> {
    state.codeshare.search(&request.query, request.page).await
}

/// Fetches one project's source, fingerprint, and trust state.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank reference, and
/// [`crate::error::ErrorCode::CodeshareUnreachable`] when the payload is invalid
/// or the origin is not the one this client is pinned to.
#[tauri::command]
pub async fn codeshare_project(
    state: State<'_, AppState>,
    request: dto::CodeshareProjectRequest,
) -> Result<SharedProject, AppError> {
    let reference = required(&request.reference, "reference")?;

    state.codeshare.project(reference).await
}

/// Records that the user reviewed one project at one fingerprint.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank reference or a
/// fingerprint that is not a SHA-256 digest, and
/// [`crate::error::ErrorCode::StorageIo`] when the trust store cannot be written.
#[tauri::command]
pub fn codeshare_trust(
    state: State<'_, AppState>,
    request: dto::CodeshareTrustRequest,
) -> Result<TrustState, AppError> {
    let reference = required(&request.reference, "reference")?;

    state.codeshare.trust(reference, &request.fingerprint)
}

#[cfg(test)]
mod tests;
