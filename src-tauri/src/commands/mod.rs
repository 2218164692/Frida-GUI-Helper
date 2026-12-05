//! IPC transport layer.
//!
//! Every module here is a thin adapter: validate the request, call one core
//! module, map the result onto a DTO, and map failures onto
//! [`AppError`](crate::error::AppError). Behaviour never lives in a command, and
//! no command touches a process, a socket, or a file directly — it asks
//! [`AppState`](crate::state::AppState) for the module that owns that concern.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::core::storage::ResolvedConnection;
use crate::core::toolchain::Tool;
use crate::error::{AppError, ErrorCode};
use crate::state::AppState;

pub mod codeshare;
pub mod device;
pub mod diagnostics;
pub mod dto;
pub mod health;
pub mod mcp;
pub mod preflight;
pub mod profile;
pub mod script;
pub mod session;
pub mod settings;
pub mod toolchain;
pub mod updater;

#[cfg(test)]
mod ipc_tests;
#[cfg(test)]
pub(crate) mod test_support;

/// Distinguishes the job ids of concurrent download commands.
static JOB_SEQ: AtomicU64 = AtomicU64::new(0);

/// Boundary validation: a field that must carry something other than whitespace.
///
/// The value is returned unchanged, because a script source or a path is not the
/// command's to rewrite.
///
/// # Errors
///
/// [`ErrorCode::ParamsInvalid`] naming the field, so the UI can point at it.
pub(crate) fn required<'a>(value: &'a str, field: &str) -> Result<&'a str, AppError> {
    if value.trim().is_empty() {
        return Err(invalid(field));
    }

    Ok(value)
}

/// A missing value at the IPC boundary.
pub(crate) fn invalid(field: &str) -> AppError {
    AppError::new(
        ErrorCode::ParamsInvalid,
        format!("{field} must not be empty"),
    )
}

/// Reads a tool name the UI sent, or explains which ones exist.
///
/// # Errors
///
/// [`ErrorCode::ParamsInvalid`] for anything that is not `adb` or `frida`.
pub(crate) fn parse_tool(raw: &str) -> Result<Tool, AppError> {
    Tool::parse(raw).ok_or_else(|| {
        AppError::new(
            ErrorCode::ParamsInvalid,
            format!("Unknown tool: {}", raw.trim()),
        )
    })
}

/// A fresh correlation id for one download/install job.
///
/// `runtime:progress` events carry it, so two concurrent prepares cannot be
/// confused for one another in the terminal.
pub(crate) fn job_id(prefix: &str) -> String {
    let sequence = JOB_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or_default();

    format!("{prefix}-{nanos:x}-{sequence:x}")
}

/// The endpoint and token a request connects with, after the saved connection is
/// consulted and every request-supplied token has been registered as a secret.
///
/// Registration happens **before** the value is used: a token that reached one
/// log line cannot be un-logged, and every command below spawns a process whose
/// argument vector could quote it. A token inherited from the saved settings was
/// registered when the settings were saved, but registering it again is free.
pub(crate) fn resolve_connection(
    state: &AppState,
    remote_host: Option<&str>,
    token: Option<&str>,
) -> ResolvedConnection {
    if let Some(token) = token.map(str::trim).filter(|token| !token.is_empty()) {
        state.diagnostics.register_secret(token);
    }

    let resolved = state.settings().connection.resolve(remote_host, token);
    if let Some(token) = resolved.token.as_deref() {
        state.diagnostics.register_secret(token);
    }

    resolved
}

/// Runs a blocking core call off the async runtime's worker threads.
///
/// A download, an archive, or a support bundle takes seconds of blocking IO; on
/// the runtime itself it would starve every other command and the event bridge
/// with it.
///
/// # Errors
///
/// Whatever the task returns, plus [`ErrorCode::Internal`] if the worker is lost.
pub(crate) async fn blocking<T, F>(task: F) -> Result<T, AppError>
where
    F: FnOnce() -> Result<T, AppError> + Send + 'static,
    T: Send + 'static,
{
    match tauri::async_runtime::spawn_blocking(task).await {
        Ok(result) => result,
        Err(error) => Err(AppError::internal(format!(
            "A background task was lost: {error}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blank_field_is_a_params_invalid_failure_naming_the_field() {
        let error = required("   ", "serial").expect_err("blank is refused");

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(error.message.contains("serial"), "{}", error.message);
        assert!(!error.retryable, "a blank field does not fix itself");
    }

    #[test]
    fn a_present_field_is_returned_verbatim() {
        assert_eq!(
            required("  Java.perform(function () {});", "source").expect("present"),
            "  Java.perform(function () {});"
        );
    }

    #[test]
    fn only_the_two_overridable_tools_parse() {
        assert_eq!(parse_tool("adb").expect("adb"), Tool::Adb);
        assert_eq!(parse_tool(" frida ").expect("frida"), Tool::Frida);
        assert_eq!(
            parse_tool("frida-ps").expect_err("not overridable").code,
            ErrorCode::ParamsInvalid
        );
    }

    #[test]
    fn job_ids_are_unique_and_prefixed() {
        let first = job_id("server");
        let second = job_id("server");

        assert!(first.starts_with("server-"));
        assert_ne!(first, second);
    }
}
