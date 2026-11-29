//! Frida GUI Helper backend: Tauri builder, IPC registration, shared metadata.
//!
//! The binary shell lives in `main.rs`; everything testable lives here so
//! `cargo test` can exercise it without a window.

pub mod bridge;
pub mod commands;
pub mod core;
pub mod error;
pub mod events;
pub mod platform;
pub mod state;

use std::sync::Arc;

use tauri::Manager;

use crate::bridge::{ShutdownHook, TauriEventSink};
use crate::events::EventSink;
use crate::state::AppState;

/// Raw contents of the repository `FRIDA_VERSION` pin, embedded at build time.
const FRIDA_VERSION_PIN: &str = include_str!("../../FRIDA_VERSION");

/// The pinned Frida component version.
///
/// `FRIDA_VERSION` is a plain text file ending in a newline, so every consumer
/// reads it through [`trim_pin`] instead of trimming at each call site.
pub fn frida_target_version() -> &'static str {
    trim_pin(FRIDA_VERSION_PIN)
}

/// Strips the surrounding whitespace a text pin file carries.
fn trim_pin(raw: &str) -> &str {
    raw.trim()
}

/// Declares the IPC surface once: the handler registration and the name list the
/// tests assert on come from the same tokens, so they cannot drift.
macro_rules! ipc_commands {
    ($($command:path),+ $(,)?) => {
        /// Every registered command, as a `module::command` path, in order.
        pub const REGISTERED_COMMANDS: &[&str] = &[$(stringify!($command)),+];

        /// The handler Tauri dispatches into.
        fn invoke_handler<R: tauri::Runtime>(
        ) -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
            tauri::generate_handler![$($command),+]
        }
    };
}

ipc_commands![
    commands::health::get_app_info,
    commands::toolchain::toolchain_snapshot,
    commands::toolchain::toolchain_set_override,
    commands::toolchain::toolchain_prepare,
    commands::toolchain::server_ensure,
    commands::device::device_list,
    commands::device::device_apps,
    commands::device::device_processes,
    commands::device::server_status,
    commands::device::server_start,
    commands::device::server_stop,
    commands::session::session_start,
    commands::session::session_stop,
    commands::session::session_restart,
    commands::session::session_list,
    commands::session::session_logs,
    commands::preflight::preflight_run,
    commands::preflight::preflight_repair,
    commands::script::script_parse,
    commands::script::script_hub_list,
    commands::script::script_local_list,
    commands::script::script_local_save,
    commands::script::script_local_delete,
    commands::script::script_local_record_run,
    commands::script::script_import,
    commands::profile::profile_list,
    commands::profile::profile_get,
    commands::profile::profile_save,
    commands::profile::profile_delete,
    commands::profile::profile_last,
    commands::profile::profile_mark_run,
    commands::settings::settings_get,
    commands::settings::settings_save,
    commands::codeshare::codeshare_search,
    commands::codeshare::codeshare_project,
    commands::codeshare::codeshare_trust,
    commands::diagnostics::diagnostics_classify,
    commands::diagnostics::diagnostics_run_operation,
    commands::diagnostics::diagnostics_bundle,
    commands::diagnostics::log_list,
    commands::diagnostics::log_clear,
];

/// Starts the desktop shell.
///
/// Startup failure is reported on stderr and ends the process with a non-zero
/// exit code: a workbench that cannot open its window has nothing to offer.
pub fn run() {
    let context = tauri::generate_context!();
    let builder = tauri::Builder::default()
        .invoke_handler(invoke_handler())
        .setup(|app| {
            let emit: Arc<dyn EventSink> = Arc::new(TauriEventSink::new(app.handle().clone()));
            let state = AppState::production(platform::native_shared(), emit)?;
            app.manage(state);

            Ok(())
        });

    match builder.build(context) {
        Ok(app) => {
            // The hook owns the engine handle, not the state: a closing window
            // must stop sessions without borrowing anything that is being torn
            // down around it.
            let shutdown = ShutdownHook::new(Arc::clone(&app.state::<AppState>().frida));

            app.run(move |_handle, event| match event {
                tauri::RunEvent::ExitRequested { .. } => {
                    shutdown.run();
                }
                tauri::RunEvent::WindowEvent {
                    event: tauri::WindowEvent::CloseRequested { .. },
                    ..
                } => {
                    shutdown.run();
                }
                _ => {}
            });
        }
        Err(error) => {
            eprintln!("frida-gui-helper: unable to start the desktop shell: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeSet;

    /// Root product version file: the single source of truth for every manifest.
    const PRODUCT_VERSION_PIN: &str = include_str!("../../VERSION");

    #[test]
    fn trim_pin_removes_trailing_newline_and_padding() {
        assert_eq!(trim_pin("17.16.4\n"), "17.16.4");
        assert_eq!(trim_pin("  17.16.4\r\n"), "17.16.4");
        assert_eq!(trim_pin("17.16.4"), "17.16.4");
    }

    #[test]
    fn embedded_pin_is_a_bare_version_without_whitespace() {
        let pin = frida_target_version();

        assert!(!pin.is_empty());
        assert_eq!(pin, pin.trim());
        assert!(
            pin.chars().all(|c| c.is_ascii_digit() || c == '.'),
            "unexpected FRIDA_VERSION pin: {pin:?}"
        );
        assert_eq!(pin.split('.').count(), 3);
    }

    #[test]
    fn crate_version_matches_the_root_version_file() {
        assert_eq!(env!("CARGO_PKG_VERSION"), trim_pin(PRODUCT_VERSION_PIN));
    }

    #[test]
    fn tauri_conf_version_matches_the_crate_version() {
        let raw = include_str!("../tauri.conf.json");
        let Ok(conf) = serde_json::from_str::<Value>(raw) else {
            panic!("tauri.conf.json must be valid JSON");
        };

        assert_eq!(
            conf.get("version").and_then(Value::as_str),
            Some(env!("CARGO_PKG_VERSION"))
        );
    }

    /// Every command in the §6.2 contract this milestone ships.
    const EXPECTED_COMMANDS: [&str; 41] = [
        "get_app_info",
        "toolchain_snapshot",
        "toolchain_set_override",
        "toolchain_prepare",
        "server_ensure",
        "device_list",
        "device_apps",
        "device_processes",
        "server_status",
        "server_start",
        "server_stop",
        "session_start",
        "session_stop",
        "session_restart",
        "session_list",
        "session_logs",
        "preflight_run",
        "preflight_repair",
        "script_parse",
        "script_hub_list",
        "script_local_list",
        "script_local_save",
        "script_local_delete",
        "script_local_record_run",
        "script_import",
        "profile_list",
        "profile_get",
        "profile_save",
        "profile_delete",
        "profile_last",
        "profile_mark_run",
        "settings_get",
        "settings_save",
        "codeshare_search",
        "codeshare_project",
        "codeshare_trust",
        "diagnostics_classify",
        "diagnostics_run_operation",
        "diagnostics_bundle",
        "log_list",
        "log_clear",
    ];

    fn short_name(path: &str) -> &str {
        path.rsplit("::").next().unwrap_or(path)
    }

    #[test]
    fn the_ipc_surface_is_every_documented_command_exactly_once() {
        let names: Vec<&str> = REGISTERED_COMMANDS
            .iter()
            .copied()
            .map(short_name)
            .collect();
        let unique: BTreeSet<&str> = names.iter().copied().collect();

        assert_eq!(names.len(), unique.len(), "a command is registered twice");
        assert_eq!(unique.len(), EXPECTED_COMMANDS.len());

        let expected: BTreeSet<&str> = EXPECTED_COMMANDS.into_iter().collect();
        assert_eq!(unique, expected);
    }

    #[test]
    fn every_registered_command_lives_in_the_commands_module() {
        for command in REGISTERED_COMMANDS {
            assert!(
                command.starts_with("commands::"),
                "{command} must live in the transport layer"
            );
        }
    }
}
