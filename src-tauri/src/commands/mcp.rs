//! The built-in MCP server: status, start, stop, and token rotation.
//!
//! Four commands in one module because they answer with one shape —
//! [`McpStatus`] — so the settings panel renders the truth whether it asked what
//! is running, started the listener, stopped it, or minted a fresh token.
//!
//! Starting is also the one write path a start *request* has. The fields a caller
//! supplies are persisted through [`AppState::save_settings`] before the listener
//! binds, so a panel that starts on a new port is a panel whose next launch uses
//! that port; a request that overrides nothing writes nothing.
//!
//! Binding and teardown stay in [`crate::core::mcp`]: this file validates a port,
//! persists what was asked for, and maps the result. No transport concerns, and
//! no second implementation of the auth policy, live here.

use tauri::State;

use crate::core::mcp::{McpConfig, McpServer, McpStatus};
use crate::error::{AppError, ErrorCode};
use crate::state::AppState;

use super::dto;

/// The lowest port an unprivileged process may bind; below this one the OS
/// refuses the bind, and a stored value that low is normalised by `storage`.
const MIN_PORT: u16 = 1024;

/// The listener as it is right now, whether or not it is running.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform with every other
/// command.
#[tauri::command]
pub fn mcp_status(state: State<'_, AppState>) -> Result<McpStatus, AppError> {
    Ok(state.mcp.status())
}

/// Starts (or restarts) the loopback listener, persisting any overrides first.
///
/// # Errors
///
/// [`ErrorCode::ParamsInvalid`] for a port outside the unprivileged range, the
/// [`AppState::save_settings`] failures, and
/// [`ErrorCode::Internal`](crate::error::ErrorCode::Internal) when the port
/// cannot be bound.
#[tauri::command]
pub async fn mcp_start(
    state: State<'_, AppState>,
    request: Option<dto::McpStartRequest>,
) -> Result<McpStatus, AppError> {
    let request = request.unwrap_or_default();

    if let Some(port) = request.port {
        if port < MIN_PORT {
            return Err(invalid_port(port));
        }
    }

    if request.persists_settings() {
        let mut settings = state.settings();
        if let Some(port) = request.port {
            settings.mcp.port = port;
        }
        if let Some(require_auth) = request.require_auth {
            settings.mcp.require_auth = require_auth;
        }
        if let Some(enabled) = request.enabled {
            settings.mcp.enabled = enabled;
        }
        state.save_settings(&settings)?;
    }

    state
        .mcp
        .start(McpConfig::from_settings(&state.settings()))
        .await
}

/// Stops the listener and reports the state it reached.
///
/// # Errors
///
/// Currently infallible; stopping is idempotent by design.
#[tauri::command]
pub async fn mcp_stop(state: State<'_, AppState>) -> Result<McpStatus, AppError> {
    Ok(state.mcp.stop().await)
}

/// Mints a new bearer token, persists it, and returns the live status.
///
/// The token never crosses this seam as a log line: `save_settings` registers it
/// with the diagnostics redactor, and the only place it is printed is the status
/// payload the panel shows to the user who is configuring an agent.
///
/// # Errors
///
/// The [`AppState::save_settings`] failures; the token in force is unchanged when
/// the write fails.
#[tauri::command]
pub async fn mcp_rotate_token(state: State<'_, AppState>) -> Result<McpStatus, AppError> {
    let mut settings = state.settings();
    settings.mcp.auth_token = McpServer::generate_token();
    state.save_settings(&settings)?;

    Ok(state.mcp.status())
}

/// A port no unprivileged listener can bind, refused at the boundary.
fn invalid_port(port: u16) -> AppError {
    AppError::new(
        ErrorCode::ParamsInvalid,
        format!("port must be between {MIN_PORT} and {}", u16::MAX),
    )
    .with_detail(format!("received {port}"))
}

#[cfg(test)]
mod tests;
