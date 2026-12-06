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
use crate::core::mcp::McpConfig;
use crate::core::storage::Theme;
use crate::events::{EventSink, LogLevel};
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
    commands::health::app_open_url,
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
    commands::session::session_call_rpc,
    commands::session::session_eval,
    commands::session::session_rpc_exports,
    commands::session::session_export_logs,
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
    commands::mcp::mcp_status,
    commands::mcp::mcp_start,
    commands::mcp::mcp_stop,
    commands::mcp::mcp_rotate_token,
    commands::codeshare::codeshare_search,
    commands::codeshare::codeshare_project,
    commands::codeshare::codeshare_trust,
    commands::diagnostics::diagnostics_classify,
    commands::diagnostics::diagnostics_run_operation,
    commands::diagnostics::diagnostics_bundle,
    commands::diagnostics::log_list,
    commands::diagnostics::log_clear,
    commands::updater::update_check,
    commands::updater::update_install,
];

/// The Tauri theme a stored [`Theme`] means.
///
/// `System` maps to `None` rather than to a concrete theme: Tauri reads `None` as
/// "follow the OS", which is what the preference says. Mapping it to `Dark` or
/// `Light` here would silently overrule the user's choice.
fn map_tauri_theme(theme: Theme) -> Option<tauri::Theme> {
    match theme {
        Theme::Dark => Some(tauri::Theme::Dark),
        Theme::Light => Some(tauri::Theme::Light),
        Theme::System => None,
    }
}

/// Paints the native window's title bar and chrome to match `theme`.
///
/// Best effort: a build with no `main` window (a headless test) and a window that
/// refuses the request both leave the workbench usable, and a save that already
/// persisted the preference must not fail over a decorative call.
fn apply_window_theme<R: tauri::Runtime>(app: &tauri::AppHandle<R>, theme: Theme) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_theme(map_tauri_theme(theme));
    }
}

/// Builds the desktop shell with `AppState` managed before `App::run` starts.
///
/// Tauri 2 defers `.setup(...)` until `App::run` enters the event loop (after
/// creating the configured windows), so calling `app.state::<AppState>()`
/// between `Builder::build` and `App::run` panics if state is only registered
/// inside `.setup(...)`. Managing `AppState` immediately after `Builder::build`
/// guarantees both the shutdown hook and the first webview IPC call observe a
/// live state.
fn build_app<R: tauri::Runtime>(
    builder: tauri::Builder<R>,
    context: tauri::Context<R>,
    platform: Arc<dyn platform::Platform>,
) -> Result<(tauri::App<R>, ShutdownHook), String> {
    let app = builder
        .invoke_handler(invoke_handler())
        .build(context)
        .map_err(|error| error.to_string())?;
    let emit: Arc<dyn EventSink> = Arc::new(TauriEventSink::new(app.handle().clone()));
    let state = AppState::production(platform, emit).map_err(|error| error.to_string())?;

    // The saved theme is applied before the first paint, so a cold start on a
    // light preference never flashes the dark title bar; the callback keeps it
    // in step with every later save, including one an MCP agent performs.
    apply_window_theme(app.handle(), state.settings().theme);
    let theme_handle = app.handle().clone();
    state.set_theme_sync(Arc::new(move |theme| {
        apply_window_theme(&theme_handle, theme);
    }));

    let shutdown = ShutdownHook::new(Arc::clone(&state.frida)).with_mcp(Arc::clone(&state.mcp));
    app.manage(state);

    Ok((app, shutdown))
}

/// Starts the built-in MCP listener when the saved settings ask for it.
///
/// Best effort by design: a port another process already owns is reported in the
/// terminal and the workbench still opens, because the desktop window is the
/// product and the endpoint is an accessory. Starting it here — after
/// `build_app` succeeded, never inside it — is also what keeps a test that only
/// builds state from binding the configured port.
fn start_mcp<R: tauri::Runtime>(app: &tauri::App<R>) {
    let state = app.state::<AppState>();
    let settings = state.settings();
    if !settings.mcp.enabled {
        return;
    }

    let mcp = Arc::clone(&state.mcp);
    let config = McpConfig::from_settings(&settings);
    if let Err(error) = tauri::async_runtime::block_on(mcp.start(config)) {
        state.logs().push(LogLevel::Error, "mcp", &error.message);
    }
}

/// Starts the desktop shell.
///
/// Startup failure is reported on stderr and ends the process with a non-zero
/// exit code: a workbench that cannot open its window has nothing to offer.
pub fn run() {
    let context = tauri::generate_context!();
    match build_app(
        tauri::Builder::default(),
        context,
        platform::native_shared(),
    ) {
        Ok((app, shutdown)) => {
            start_mcp(&app);

            // The hook owns the engine handle, not the state: a closing window
            // must stop sessions without borrowing anything that is being torn
            // down around it.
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
    const EXPECTED_COMMANDS: [&str; 52] = [
        "get_app_info",
        "app_open_url",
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
        "session_call_rpc",
        "session_eval",
        "session_rpc_exports",
        "session_export_logs",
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
        "mcp_status",
        "mcp_start",
        "mcp_stop",
        "mcp_rotate_token",
        "codeshare_search",
        "codeshare_project",
        "codeshare_trust",
        "diagnostics_classify",
        "diagnostics_run_operation",
        "diagnostics_bundle",
        "log_list",
        "log_clear",
        "update_check",
        "update_install",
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

    #[test]
    fn a_system_theme_asks_tauri_to_follow_the_operating_system() {
        assert_eq!(map_tauri_theme(Theme::Dark), Some(tauri::Theme::Dark));
        assert_eq!(map_tauri_theme(Theme::Light), Some(tauri::Theme::Light));
        assert_eq!(
            map_tauri_theme(Theme::System),
            None,
            "`None` is how Tauri is told to follow the OS"
        );
    }

    #[test]
    fn a_headless_build_ignores_the_window_theme_instead_of_failing() {
        let fake_platform = Arc::new(crate::platform::fake::FakePlatform::new());
        let (app, _shutdown) = build_app(
            tauri::test::mock_builder(),
            tauri::test::mock_context(tauri::test::noop_assets()),
            fake_platform,
        )
        .expect("build_app must succeed with isolated fake platform");

        // The mock context creates no `main` webview, so this is the branch a
        // windowless build takes; it must be a no-op rather than a panic.
        apply_window_theme(app.handle(), Theme::Light);
        apply_window_theme(app.handle(), Theme::System);
    }

    #[test]
    fn build_app_manages_state_and_shutdown_hook_before_run_starts() {
        let fake_platform = Arc::new(crate::platform::fake::FakePlatform::new());
        let (app, shutdown) = build_app(
            tauri::test::mock_builder(),
            tauri::test::mock_context(tauri::test::noop_assets()),
            fake_platform,
        )
        .expect("build_app must succeed with isolated fake platform");

        // Regression guard: reading managed AppState immediately after build
        // (before App::run invokes setup) must succeed rather than panicking.
        let state = app.state::<AppState>();
        assert!(state.frida.list().is_empty());
        assert_eq!(shutdown.run(), 0);
        assert!(shutdown.is_done());
    }
}
