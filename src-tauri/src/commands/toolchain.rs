//! Toolchain resolution, managed installs, and the single-ABI server cache.
//!
//! `toolchain_snapshot` is the always-visible truth the UI explains a surprising
//! version with (docs/ARCHITECTURE.md §5.1); `toolchain_prepare` and
//! `server_ensure` are the two explicit download actions. Nothing here downloads
//! on its own, and nothing here probes a tool: the resolver owns that.

use std::path::PathBuf;

use tauri::State;

use crate::core::toolchain::{
    Abi, PrepareRequest, ServerArtifact, ServerRequest, ToolchainSnapshot,
};
use crate::error::AppError;
use crate::state::AppState;

use super::{blocking, dto, job_id, parse_tool, required};

/// Every tool's current binding, source, and failures.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform.
#[tauri::command]
pub fn toolchain_snapshot(state: State<'_, AppState>) -> Result<ToolchainSnapshot, AppError> {
    Ok(state.toolchain.snapshot())
}

/// Pins one tool to an explicit path, or clears the pin.
///
/// The choice is persisted with the other settings, so it survives a restart.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for an unknown tool, and the storage
/// failures of a settings write.
#[tauri::command]
pub fn toolchain_set_override(
    state: State<'_, AppState>,
    request: dto::ToolchainSetOverrideRequest,
) -> Result<ToolchainSnapshot, AppError> {
    let tool = parse_tool(&request.tool)?;
    let path = request
        .path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);

    state.set_tool_override(tool, path)
}

/// Installs one verified archive into the managed directory.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for an unknown tool or a missing
/// `url`, [`crate::error::ErrorCode::ChecksumMismatch`] when no digest was
/// supplied, and the download failures of the resolver.
#[tauri::command]
pub async fn toolchain_prepare(
    state: State<'_, AppState>,
    request: dto::ToolchainPrepareRequest,
) -> Result<ToolchainSnapshot, AppError> {
    let tool = parse_tool(&request.tool)?;
    let url = required(request.url.as_deref().unwrap_or_default(), "url")?.to_owned();
    let mut prepare = PrepareRequest::new(tool, url, job_id(tool.name()));
    if let Some(digest) = request.digest {
        prepare = prepare.with_digest(digest);
    }
    if let Some(version) = request.version {
        prepare = prepare.with_expected_version(version);
    }

    let toolchain = state.toolchain.clone();
    blocking(move || toolchain.prepare(&prepare)).await?;

    Ok(state.toolchain.snapshot())
}

/// Ensures exactly one ABI of the matching `frida-server` is cached and verified.
///
/// # Errors
///
/// [`crate::error::ErrorCode::AbiUnsupported`] for an unknown ABI,
/// [`crate::error::ErrorCode::ToolchainMissing`] when no CLI version is known
/// and none was given, and the cache's download/verify failures.
#[tauri::command]
pub async fn server_ensure(
    state: State<'_, AppState>,
    request: dto::ServerEnsureRequest,
) -> Result<ServerArtifact, AppError> {
    Abi::normalize(&request.abi)?;
    let version = match request.version.as_deref().map(str::trim) {
        Some(version) if !version.is_empty() => version.to_owned(),
        _ => state.frida_version()?,
    };
    let mut server = ServerRequest::new(version, request.abi, job_id("server"));
    if let Some(digest) = request.digest {
        server = server.with_digest(digest);
    }
    if let Some(url) = request.url.filter(|url| !url.trim().is_empty()) {
        server = server.with_url(url);
    }

    let cache = state.toolchain.server();
    blocking(move || cache.ensure(&server)).await
}

#[cfg(test)]
mod tests;
