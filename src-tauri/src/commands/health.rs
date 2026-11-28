//! Application identity for the workbench shell.
//!
//! `get_app_info` is the M0 tracer bullet: it proves the IPC seam end to end
//! without touching a device, a process, or the filesystem at runtime.

use serde::Serialize;

use crate::error::AppError;

/// Human-readable product name.
const APP_NAME: &str = "Frida GUI Helper";

/// Toolchain strategy this build ships with: probe the host before downloading.
const TOOLCHAIN_MODE: &str = "system-first";

/// Identity and pinned versions the workbench header displays.
///
/// Serialises as camelCase to match `frontend/src/lib/types.ts`.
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
}
