//! Device transport: enumeration, applications, processes, and `frida-server`.
//!
//! Every call names a serial; nothing here guesses one. `device_list` is the only
//! command that works without one, because it is how the user picks it.

use tauri::State;

use crate::core::adb::{
    AppEntry, Device, ProcessInfo, ServerStartRequest, ServerStatus, ServerStop,
};
use crate::core::toolchain::{Abi, ServerRequest};
use crate::error::{AppError, ErrorCode};
use crate::state::AppState;

use super::{blocking, dto, job_id, required, resolve_connection};

/// Every attached transport, authorized or not.
///
/// # Errors
///
/// [`crate::error::ErrorCode::AdbUnavailable`] when the daemon cannot be reached.
#[tauri::command]
pub async fn device_list(state: State<'_, AppState>) -> Result<Vec<Device>, AppError> {
    state.adb.devices().await
}

/// Installed packages on one device, or at one remote/gadget endpoint.
///
/// A remote endpoint and a Gadget have no `adb` channel, so the list comes from
/// `frida-ps -ai`; a USB iPhone has no `adb` channel either, and its packages are
/// iOS bundles the same call reports.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial when the request
/// is not remote, [`crate::error::ErrorCode::DeviceNotFound`] for a malformed
/// endpoint, and the classified `adb` or `frida-ps` failure otherwise.
#[tauri::command]
pub async fn device_apps(
    state: State<'_, AppState>,
    request: dto::DeviceAppsRequest,
) -> Result<Vec<AppEntry>, AppError> {
    let connection = resolve_connection(
        &state,
        request.remote_host.as_deref(),
        request.token.as_deref(),
    );

    if connection.is_remote() {
        return state
            .adb
            .frida_apps(
                None,
                connection.remote_host.as_deref(),
                connection.token.as_deref(),
                request.include_system,
            )
            .await;
    }

    let serial = required(&request.serial, "serial")?;
    if state.adb.is_ios_serial(serial) {
        return state
            .adb
            .frida_apps(Some(serial), None, None, request.include_system)
            .await;
    }

    state.adb.apps(serial, request.include_system).await
}

/// Running processes on one device, or on one remote endpoint.
///
/// A remote endpoint has no `adb` channel, so the list comes from `frida-ps`
/// instead of `ps -A`: that is the list the server itself believes in, and it is
/// the only one that exists without USB.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial when the request
/// is not remote, [`crate::error::ErrorCode::DeviceNotFound`] for a malformed
/// endpoint, and the classified `adb` or `frida-ps` failure otherwise.
#[tauri::command]
pub async fn device_processes(
    state: State<'_, AppState>,
    request: dto::DeviceProcessesRequest,
) -> Result<Vec<ProcessInfo>, AppError> {
    let connection = resolve_connection(
        &state,
        request.remote_host.as_deref(),
        request.token.as_deref(),
    );

    if let Some(host) = connection.remote_host.as_deref() {
        return state
            .adb
            .frida_processes(None, Some(host), connection.token.as_deref())
            .await;
    }

    let serial = required(&request.serial, "serial")?;
    if state.adb.is_ios_serial(serial) {
        return state.adb.frida_processes(Some(serial), None, None).await;
    }

    state.adb.processes(serial).await
}

/// Reads the device's `frida-server` state, or the state of one remote or Gadget
/// endpoint, without changing anything.
///
/// A USB iPhone is probed over Frida's own USB transport (`usb-frida://ios`) and a
/// Gadget reports `gadget://<host>`, so neither needs an `adb` channel.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial when the request
/// is not remote or a Gadget, [`crate::error::ErrorCode::DeviceNotFound`] for a
/// malformed endpoint, and the classified `adb` or `frida-ps` failure otherwise.
#[tauri::command]
pub async fn server_status(
    state: State<'_, AppState>,
    request: dto::ServerStatusRequest,
) -> Result<ServerStatus, AppError> {
    let connection = resolve_connection(
        &state,
        request.remote_host.as_deref(),
        request.token.as_deref(),
    );

    if let Some(host) = connection.remote_host.as_deref() {
        return if connection.is_gadget() {
            state
                .adb
                .gadget_server_status(host, connection.token.as_deref())
                .await
        } else {
            state
                .adb
                .remote_server_status(host, connection.token.as_deref())
                .await
        };
    }

    let serial = required(&request.serial, "serial")?;
    // A USB iPhone's `frida-server` is a LaunchDaemon the host cannot push to; it
    // is probed over Frida's own USB transport instead.
    if state.adb.is_ios_serial(serial) {
        return state.adb.usb_frida_server_status(serial).await;
    }

    let remote = request
        .remote_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty());

    state.adb.server_status(serial, remote).await
}

/// Pushes (when needed), verifies, and launches the server.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial,
/// [`crate::error::ErrorCode::ServerPushFailed`] when the artifact cannot be
/// installed, [`crate::error::ErrorCode::ServerVersionMismatch`] for a mismatched
/// binary, and [`crate::error::ErrorCode::ServerNotRunning`] when no pid appears.
#[tauri::command]
pub async fn server_start(
    state: State<'_, AppState>,
    request: dto::ServerStartRequest,
) -> Result<ServerStatus, AppError> {
    let serial = required(&request.serial, "serial")?;
    refuse_ios_server_lifecycle(&state, serial)?;
    let has_local = request
        .local_path
        .as_deref()
        .is_some_and(|path| !path.trim().is_empty());
    let mut start = ServerStartRequest::new(serial);
    if let Some(path) = non_empty(request.local_path) {
        start = start.with_local_path(path);
    }
    if let Some(path) = non_empty(request.remote_path) {
        start = start.with_remote_path(path);
    }
    if request.force_restart {
        start = start.with_force_restart();
    }

    match state.adb.server_start(start.clone()).await {
        Ok(status) => Ok(status),
        Err(error)
            if !has_local
                && matches!(
                    error.code,
                    ErrorCode::ServerNotRunning | ErrorCode::ServerVersionMismatch
                ) =>
        {
            if let Some(cached) = cached_server_for_device(&state, serial).await {
                return state.adb.server_start(start.with_local_path(cached)).await;
            }
            Err(error)
        }
        Err(error) => Err(error),
    }
}

/// Returns a verified local cache entry for `(cli_version, device_abi)` if one
/// already exists on disk; never downloads.
async fn cached_server_for_device(state: &AppState, serial: &str) -> Option<std::path::PathBuf> {
    let version = state.frida_version().ok()?;
    let device_abi = state.adb.probe_abi(serial).await.ok()?;
    let abi = Abi::normalize(&device_abi).ok()?;
    let cache = state.toolchain.server();
    if !cache.path_for(&version, abi).ok()?.is_file() {
        return None;
    }

    let request = ServerRequest::new(version, device_abi, job_id("server-cache"));
    blocking(move || cache.ensure(&request))
        .await
        .ok()
        .map(|artifact| artifact.path)
}

/// Stops every `frida-server` process on one device.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial, and
/// [`crate::error::ErrorCode::Internal`] when a pid survives every strategy.
#[tauri::command]
pub async fn server_stop(
    state: State<'_, AppState>,
    request: dto::ServerStopRequest,
) -> Result<ServerStop, AppError> {
    let serial = required(&request.serial, "serial")?;
    refuse_ios_server_lifecycle(&state, serial)?;

    state.adb.server_stop(serial).await
}

/// Refuses to push, launch, or kill a jailbroken iPhone's `frida-server`.
///
/// The server on iOS is installed by Sileo and run by a LaunchDaemon that `adb`
/// cannot reach at all, so a lifecycle command that returned a transport failure
/// would misdescribe the problem. Naming the mechanism is the actionable answer.
///
/// # Errors
///
/// [`ErrorCode::ParamsInvalid`] for a USB iOS serial.
fn refuse_ios_server_lifecycle(state: &AppState, serial: &str) -> Result<(), AppError> {
    if !state.adb.is_ios_serial(serial) {
        return Ok(());
    }

    Err(AppError::new(
        ErrorCode::ParamsInvalid,
        format!(
            "{serial} is a jailbroken iPhone: its frida-server is managed by the device's LaunchDaemon and Sileo, not by adb"
        ),
    )
    .with_detail(
        "Install or update frida-server on the device from its own package manager, then connect over Frida's USB transport; this workbench never pushes to an iOS device."
            .to_owned(),
    ))
}

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests;
