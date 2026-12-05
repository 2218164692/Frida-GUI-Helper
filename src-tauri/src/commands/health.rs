//! Application identity for the workbench shell.
//!
//! `get_app_info` is the M0 tracer bullet: it proves the IPC seam end to end
//! without touching a device, a process, or the filesystem at runtime.

use serde::Serialize;
use tauri::State;

use crate::core::updater::allowlisted_external_url;
use crate::error::AppError;
use crate::state::AppState;

use super::dto;

/// Human-readable product name.
const APP_NAME: &str = "Frida GUI Helper";

/// Toolchain strategy this build ships with: probe the host before downloading.
const TOOLCHAIN_MODE: &str = "system-first";

/// Identity and pinned versions the workbench header displays.
///
/// Serialises as camelCase to match `frontend/src/ipc/types.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    /// Product name shown in the shell.
    pub name: String,
    /// Application version, taken from the crate manifest so `VERSION` is the
    /// single source of truth.
    pub version: String,
    /// Target operating system, e.g. `windows`.
    pub platform: String,
    /// Target architecture, e.g. `x86_64`.
    pub arch: String,
    /// Frida component version pinned by the repository `FRIDA_VERSION` file.
    pub frida_target_version: String,
    /// Toolchain resolution strategy: system-first with optional managed mode.
    pub toolchain_mode: String,
}

impl AppInfo {
    /// Builds the payload from compile-time metadata; cannot fail.
    pub fn current() -> Self {
        Self {
            name: APP_NAME.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            platform: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
            frida_target_version: crate::frida_target_version().to_owned(),
            toolchain_mode: TOOLCHAIN_MODE.to_owned(),
        }
    }
}

/// Returns the application identity and pinned component versions.
///
/// # Errors
///
/// Currently infallible; the `Result` keeps the seam uniform with every other
/// command so callers never special-case this one.
#[tauri::command]
pub fn get_app_info() -> Result<AppInfo, AppError> {
    Ok(AppInfo::current())
}

/// Opens one allowlisted address in the user's browser.
///
/// The allowlist is the updater's, not the frontend's: a link the UI can render
/// is not a link this application may launch, so the two origins the product
/// allows are decided once, in `core::updater` (docs/ARCHITECTURE.md §4.12).
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for any address outside those two
/// origins, and the platform's own failure when no browser can be started.
#[tauri::command]
pub fn app_open_url(
    state: State<'_, AppState>,
    request: dto::OpenUrlRequest,
) -> Result<(), AppError> {
    let url = allowlisted_external_url(&request.url)?;

    state.platform.open_url(&url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn payload_reports_manifest_and_repository_metadata() {
        let info = AppInfo::current();

        assert_eq!(info.name, "Frida GUI Helper");
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(info.platform, std::env::consts::OS);
        assert_eq!(info.arch, std::env::consts::ARCH);
        assert_eq!(info.frida_target_version, crate::frida_target_version());
        assert_eq!(info.toolchain_mode, "system-first");
    }

    #[test]
    fn command_returns_the_same_payload() {
        let Ok(info) = get_app_info() else {
            panic!("get_app_info must not fail");
        };

        assert_eq!(info, AppInfo::current());
    }

    #[test]
    fn payload_uses_camel_case_wire_field_names() {
        let Ok(encoded) = serde_json::to_value(AppInfo::current()) else {
            panic!("AppInfo must serialise");
        };
        let Value::Object(fields) = &encoded else {
            panic!("AppInfo must serialise to a JSON object");
        };

        let mut keys: Vec<&str> = fields.keys().map(String::as_str).collect();
        keys.sort_unstable();

        assert_eq!(
            keys,
            [
                "arch",
                "fridaTargetVersion",
                "name",
                "platform",
                "toolchainMode",
                "version",
            ]
        );
        assert_eq!(
            encoded.get("fridaTargetVersion").and_then(Value::as_str),
            Some(crate::frida_target_version())
        );
    }

    /// The two origins the product allows a browser to be opened on.
    const ALLOWED: [&str; 3] = [
        "https://github.com/2218164692/Frida-GUI-Helper",
        "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1",
        "https://linux.do/t/topic/12345",
    ];

    #[test]
    fn app_open_url_opens_exactly_the_allowlisted_origins() {
        let harness = crate::commands::test_support::Harness::new();

        for url in ALLOWED {
            app_open_url(
                harness.state(),
                dto::OpenUrlRequest {
                    url: url.to_owned(),
                },
            )
            .expect("an allowlisted address opens");
        }

        assert_eq!(harness.platform.opened_urls(), ALLOWED);
    }

    #[test]
    fn app_open_url_refuses_another_origin_without_touching_the_browser() {
        let harness = crate::commands::test_support::Harness::new();

        for url in [
            "https://evil.example/phish",
            "http://github.com/2218164692/Frida-GUI-Helper",
            "javascript:alert(1)",
            "",
        ] {
            let error = app_open_url(
                harness.state(),
                dto::OpenUrlRequest {
                    url: url.to_owned(),
                },
            )
            .expect_err("the address is not one this application may open");

            assert_eq!(
                error.code,
                crate::error::ErrorCode::ParamsInvalid,
                "{url:?}"
            );
        }

        assert!(
            harness.platform.opened_urls().is_empty(),
            "a refused link never reaches the shell"
        );
    }
}
