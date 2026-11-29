//! Scripts: the `@frida-gui` schema, the curated hub, and the local library.
//!
//! `script_parse` is pure — it reads a string and returns the form the script
//! declares — so the editor can show the parameter panel before anything is
//! saved or run (docs/ARCHITECTURE.md §4.6). `script_hub_list` hands the editor
//! the shipped templates, and the library commands are the store's own
//! interface, one call each.

use std::path::Path;

use tauri::State;

use crate::core::script_hub::{ScriptHub, ScriptTemplate};
use crate::core::script_params::{self, ParameterSchema};
use crate::core::storage::{LocalScript, ScriptSaveRequest};
use crate::error::AppError;
use crate::state::AppState;

use super::dto;
use super::required;

/// Extracts the declared parameter schema, or `null` for a legacy script.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank source, and
/// [`crate::error::ErrorCode::ScriptInvalid`] when the metadata block is
/// malformed or declares a parameter that cannot be rendered.
#[tauri::command]
pub fn script_parse(request: dto::ScriptParseRequest) -> Result<Option<ParameterSchema>, AppError> {
    let source = required(&request.source, "source")?;

    script_params::parse(source)
}

/// Every curated Script Hub template, in catalog order.
///
/// The hub is compiled-in data: this command reads no file, no device, and no
/// setting, so it answers identically in browser preview and offline. The
/// parameter schema travels with the source, which is what lets the editor show
/// a template's form before the `script_parse` round trip lands.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn script_hub_list() -> Result<Vec<ScriptTemplate>, AppError> {
    Ok(ScriptHub::list())
}

/// Every saved script, favourites first within the store's own order.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn script_local_list(state: State<'_, AppState>) -> Result<Vec<LocalScript>, AppError> {
    Ok(state.storage.scripts().list())
}

/// Creates or replaces one saved script.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank source or name, and
/// [`crate::error::ErrorCode::StorageIo`] when the library cannot be written.
#[tauri::command]
pub fn script_local_save(
    state: State<'_, AppState>,
    request: ScriptSaveRequest,
) -> Result<LocalScript, AppError> {
    required(&request.source, "source")?;
    required(&request.name, "name")?;

    state.storage.scripts().save(request)
}

/// Deletes one saved script. An unknown id is not an error: it is already gone.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id, and
/// [`crate::error::ErrorCode::StorageIo`] when the library cannot be written.
#[tauri::command]
pub fn script_local_delete(
    state: State<'_, AppState>,
    request: dto::RecordIdRequest,
) -> Result<(), AppError> {
    state.storage.scripts().delete(required(&request.id, "id")?)
}

/// Records that one saved script was run just now.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank id, and the storage
/// failures of a write.
#[tauri::command]
pub fn script_local_record_run(
    state: State<'_, AppState>,
    request: dto::RecordIdRequest,
) -> Result<(), AppError> {
    state
        .storage
        .scripts()
        .record_run(required(&request.id, "id")?)
}

/// Reads a file the user picked, without saving it.
///
/// The picker is the frontend's; the read, the UTF-8 check, and the size cap are
/// the store's, so a 40 MB binary is refused before it reaches the webview.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank path, a directory, a
/// non-UTF-8 file, or one over the 2 MiB limit, and
/// [`crate::error::ErrorCode::StorageIo`] when it cannot be read.
#[tauri::command]
pub fn script_import(
    state: State<'_, AppState>,
    request: dto::ScriptImportRequest,
) -> Result<dto::ImportedScriptDto, AppError> {
    let path = required(&request.path, "path")?;

    state
        .storage
        .scripts()
        .import_file(Path::new(path))
        .map(dto::ImportedScriptDto::from)
}

#[cfg(test)]
mod tests;
