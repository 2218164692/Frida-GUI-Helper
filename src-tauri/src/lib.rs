//! Frida GUI Helper backend: Tauri builder, IPC registration, shared metadata.
//!
//! The binary shell lives in `main.rs`; everything testable lives here so
//! `cargo test` can exercise it without a window.

pub mod commands;
pub mod core;
pub mod error;
pub mod events;
pub mod platform;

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

/// Starts the desktop shell.
///
/// Startup failure is reported on stderr and ends the process with a non-zero
/// exit code: a workbench that cannot open its window has nothing to offer.
pub fn run() {
    let context = tauri::generate_context!();
    let builder = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![commands::health::get_app_info]);

    match builder.build(context) {
        Ok(app) => app.run(|_handle, _event| {}),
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
}
