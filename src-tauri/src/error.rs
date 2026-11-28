//! Errors that cross the Tauri IPC boundary.
//!
//! A command never returns a raw backend error: every failure is converted into
//! an [`AppError`] whose `code` is a stable, machine-readable string, whose
//! `message` is safe to display, and whose `recovery` names the action that most
//! often resolves it (docs/ARCHITECTURE.md §6.3).
//!
//! Redaction happens at the source — the diagnostics module owns it once that
//! module lands — so this envelope only guarantees the size cap: an
//! unbounded subprocess stream or a 40 MB stack trace must never reach the
//! webview.

use serde::Serialize;
use thiserror::Error;

/// Maximum number of bytes an [`AppError::detail`] may carry.
///
/// 4 KiB is enough for a redacted command line plus a stack head, and small
/// enough that a hundred queued events cannot stall the IPC bridge.
pub const MAX_DETAIL_BYTES: usize = 4096;

/// Appended to a truncated detail so the reader knows text was removed.
const TRUNCATION_MARKER: &str = "...";

/// Stable, string-serialised error codes (docs/ARCHITECTURE.md §6.3).
///
/// Codes are part of the IPC contract: the frontend switches on `code`, never on
/// `message` text. Adding a variant is additive; renaming one is breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// No `adb`/`frida` executable was found in any resolution source.
    ToolchainMissing,
    /// The desktop CLI and the device server disagree on the Frida version.
    ToolchainVersionMismatch,
    /// An executable was found but its `--version` probe failed or timed out.
    ToolchainProbeFailed,
    /// `adb` exists but its server is not answering.
    AdbUnavailable,
    /// The requested serial is not attached any more.
    DeviceNotFound,
    /// The device is attached but the host key was not accepted on it.
    DeviceUnauthorized,
    /// The device ABI has no matching server artifact.
    AbiUnsupported,
    /// `frida-server` is not running on the device.
    ServerNotRunning,
    /// A server is running but its version differs from the desktop CLI.
    ServerVersionMismatch,
    /// Pushing the server artifact to the device failed.
    ServerPushFailed,
    /// The attach target is not present on the device.
    TargetNotFound,
    /// A spawned process did not become ready inside the deadline.
    SpawnTimeout,
    /// The session id is unknown: it was never created or already cleaned up.
    SessionNotFound,
    /// The session's process ended on its own.
    SessionExited,
    /// The script does not compile or violates the pragma contract.
    ScriptInvalid,
    /// Submitted parameter values do not satisfy the parsed schema.
    ParamsInvalid,
    /// A stored file is unreadable JSON or a future schema version.
    StorageCorrupt,
    /// A filesystem operation failed.
    StorageIo,
    /// CodeShare could not be reached or answered with an invalid payload.
    CodeshareUnreachable,
    /// The fetched source no longer matches the reviewed fingerprint.
    CodeshareFingerprintMismatch,
    /// A managed download failed mid-transfer.
    DownloadFailed,
    /// An artifact's SHA-256 digest is missing or does not match.
    ChecksumMismatch,
    /// The user cancelled the operation.
    Cancelled,
    /// Unexpected failure with no more specific classification.
    Internal,
}

impl ErrorCode {
    /// Every code, in the order §6.3 lists them.
    pub const ALL: [Self; 24] = [
        Self::ToolchainMissing,
        Self::ToolchainVersionMismatch,
        Self::ToolchainProbeFailed,
        Self::AdbUnavailable,
        Self::DeviceNotFound,
        Self::DeviceUnauthorized,
        Self::AbiUnsupported,
        Self::ServerNotRunning,
        Self::ServerVersionMismatch,
        Self::ServerPushFailed,
        Self::TargetNotFound,
        Self::SpawnTimeout,
        Self::SessionNotFound,
        Self::SessionExited,
        Self::ScriptInvalid,
        Self::ParamsInvalid,
        Self::StorageCorrupt,
        Self::StorageIo,
        Self::CodeshareUnreachable,
        Self::CodeshareFingerprintMismatch,
        Self::DownloadFailed,
        Self::ChecksumMismatch,
        Self::Cancelled,
        Self::Internal,
    ];

    /// The exact string this code serialises to.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ToolchainMissing => "toolchain_missing",
            Self::ToolchainVersionMismatch => "toolchain_version_mismatch",
            Self::ToolchainProbeFailed => "toolchain_probe_failed",
            Self::AdbUnavailable => "adb_unavailable",
            Self::DeviceNotFound => "device_not_found",
            Self::DeviceUnauthorized => "device_unauthorized",
            Self::AbiUnsupported => "abi_unsupported",
            Self::ServerNotRunning => "server_not_running",
            Self::ServerVersionMismatch => "server_version_mismatch",
            Self::ServerPushFailed => "server_push_failed",
            Self::TargetNotFound => "target_not_found",
            Self::SpawnTimeout => "spawn_timeout",
            Self::SessionNotFound => "session_not_found",
            Self::SessionExited => "session_exited",
            Self::ScriptInvalid => "script_invalid",
            Self::ParamsInvalid => "params_invalid",
            Self::StorageCorrupt => "storage_corrupt",
            Self::StorageIo => "storage_io",
            Self::CodeshareUnreachable => "codeshare_unreachable",
            Self::CodeshareFingerprintMismatch => "codeshare_fingerprint_mismatch",
            Self::DownloadFailed => "download_failed",
            Self::ChecksumMismatch => "checksum_mismatch",
            Self::Cancelled => "cancelled",
            Self::Internal => "internal",
        }
    }

    /// Whether repeating the same request can succeed without other changes.
    ///
    /// A wrong ABI or an unaccepted host key stays wrong on retry; a busy port or
    /// a stalled transfer usually does not. The answer drives the Retry button,
    /// so it is a product decision, not an inference.
    #[must_use]
    pub const fn retryable(self) -> bool {
        matches!(
            self,
            Self::ToolchainProbeFailed
                | Self::AdbUnavailable
                | Self::DeviceNotFound
                | Self::ServerPushFailed
                | Self::SpawnTimeout
                | Self::StorageIo
                | Self::CodeshareUnreachable
                | Self::DownloadFailed
                | Self::ChecksumMismatch
                | Self::Cancelled
        )
    }

    /// The recovery action that most often resolves this class of failure.
    ///
    /// `None` means there is nothing to offer: the user asked to cancel, or the
    /// failure is unclassified.
    #[must_use]
    pub const fn default_recovery(self) -> Option<RecoveryKind> {
        let kind = match self {
            Self::ToolchainMissing => RecoveryKind::OpenSettings,
            Self::ToolchainVersionMismatch => RecoveryKind::RunPreflight,
            Self::ToolchainProbeFailed => RecoveryKind::ResetOverride,
            Self::AdbUnavailable | Self::DeviceNotFound | Self::DeviceUnauthorized => {
                RecoveryKind::Redetect
            }
            Self::AbiUnsupported => RecoveryKind::RunPreflight,
            Self::ServerNotRunning => RecoveryKind::StartServer,
            Self::ServerVersionMismatch | Self::ServerPushFailed => RecoveryKind::FetchServer,
            Self::TargetNotFound => RecoveryKind::AttachInstead,
            Self::SpawnTimeout | Self::SessionNotFound | Self::SessionExited => RecoveryKind::Retry,
            Self::ScriptInvalid | Self::ParamsInvalid | Self::CodeshareFingerprintMismatch => {
                RecoveryKind::ReviewScript
            }
            Self::StorageCorrupt => RecoveryKind::OpenSettings,
            Self::StorageIo
            | Self::CodeshareUnreachable
            | Self::DownloadFailed
            | Self::ChecksumMismatch => RecoveryKind::Retry,
            Self::Cancelled | Self::Internal => return None,
        };

        Some(kind)
    }
}

/// What the user can do about a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryKind {
    /// Run the same request again.
    Retry,
    /// Re-enumerate devices and pick the target again.
    Redetect,
    /// Start `frida-server` on the device.
    StartServer,
    /// Fetch the server artifact that matches the desktop CLI.
    FetchServer,
    /// Switch the injection mode to attach.
    AttachInstead,
    /// Open the settings panel.
    OpenSettings,
    /// Clear the tool path override and resolve again.
    ResetOverride,
    /// Run the pre-flight checks and repair from there.
    RunPreflight,
    /// Review the script before running it again.
    ReviewScript,
}

impl RecoveryKind {
    /// Every kind, in the order §6.3 lists them.
    pub const ALL: [Self; 9] = [
        Self::Retry,
        Self::Redetect,
        Self::StartServer,
        Self::FetchServer,
        Self::AttachInstead,
        Self::OpenSettings,
        Self::ResetOverride,
        Self::RunPreflight,
        Self::ReviewScript,
    ];

    /// The exact string this kind serialises to.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Redetect => "redetect",
            Self::StartServer => "start_server",
            Self::FetchServer => "fetch_server",
            Self::AttachInstead => "attach_instead",
            Self::OpenSettings => "open_settings",
            Self::ResetOverride => "reset_override",
            Self::RunPreflight => "run_preflight",
            Self::ReviewScript => "review_script",
        }
    }

    /// Default button label, before localisation.
    #[must_use]
    pub const fn default_label(self) -> &'static str {
        match self {
            Self::Retry => "Retry",
            Self::Redetect => "Re-detect device",
            Self::StartServer => "Start Frida server",
            Self::FetchServer => "Fetch matching server",
            Self::AttachInstead => "Attach instead",
            Self::OpenSettings => "Open settings",
            Self::ResetOverride => "Reset tool override",
            Self::RunPreflight => "Run pre-flight checks",
            Self::ReviewScript => "Review script",
        }
    }
}

/// A concrete recovery button the workbench can render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryAction {
    /// What the button does.
    pub kind: RecoveryKind,
    /// User-facing text, already redacted.
    pub label: String,
    /// Optional subject: a check id, session id, CodeShare reference, or tool.
    pub target: Option<String>,
}

impl RecoveryAction {
    /// Builds the action with the kind's default label.
    #[must_use]
    pub fn new(kind: RecoveryKind) -> Self {
        Self {
            kind,
            label: kind.default_label().to_owned(),
            target: None,
        }
    }

    /// Overrides the label, e.g. with a localised or context-specific verb.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    /// Names the subject the action applies to.
    #[must_use]
    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }
}

/// A typed, serialisable error returned by every command.
///
/// The wire shape is fixed at five fields, always present, all camelCase:
/// `code`, `message`, `detail`, `recovery`, `retryable`. Absent optional values
/// serialise as `null` so the frontend type mirror stays non-optional.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize)]
#[error("{message}")]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    /// Stable classification the frontend can act on.
    pub code: ErrorCode,
    /// User-facing description, already redacted.
    pub message: String,
    /// Terminal and bundle material.
    ///
    /// Text is redacted before it is set and is capped at [`MAX_DETAIL_BYTES`]
    /// here; the diagnostics module owns the redaction rules.
    pub detail: Option<String>,
    /// The action that most often resolves this failure.
    pub recovery: Option<RecoveryAction>,
    /// Whether repeating the request is worth offering.
    pub retryable: bool,
}

impl AppError {
    /// Builds an error with the code's default recovery action and retry policy.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
            recovery: code.default_recovery().map(RecoveryAction::new),
            retryable: code.retryable(),
        }
    }

    /// Attaches already-redacted diagnostic text, capped at
    /// [`MAX_DETAIL_BYTES`] on a UTF-8 boundary.
    #[must_use]
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(cap_detail(detail.into()));
        self
    }

    /// Replaces the recovery action implied by the code.
    #[must_use]
    pub fn with_recovery(mut self, action: RecoveryAction) -> Self {
        self.recovery = Some(action);
        self
    }

    /// An unexpected failure: the wrapper used when nothing more specific fits.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    /// The user stopped the operation; no recovery is offered.
    #[must_use]
    pub fn cancelled() -> Self {
        Self::new(ErrorCode::Cancelled, "Operation cancelled")
    }

    /// No executable for `tool` on this host, with a settings recovery.
    #[must_use]
    pub fn toolchain_missing(tool: &str) -> Self {
        Self::new(
            ErrorCode::ToolchainMissing,
            format!("{tool} was not found on this host"),
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::OpenSettings).with_target(tool))
    }

    /// The serial is gone, so the user has to re-detect devices.
    #[must_use]
    pub fn device_not_found(serial: &str) -> Self {
        Self::new(
            ErrorCode::DeviceNotFound,
            format!("Device {serial} is no longer attached"),
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::Redetect).with_target(serial))
    }

    /// The session id is unknown: it was never created or is already cleaned up.
    #[must_use]
    pub fn session_not_found(session_id: &str) -> Self {
        Self::new(
            ErrorCode::SessionNotFound,
            format!("Session {session_id} is not running"),
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::Retry).with_target(session_id))
    }
}

impl From<std::io::Error> for AppError {
    fn from(error: std::io::Error) -> Self {
        Self::new(ErrorCode::StorageIo, "A filesystem operation failed")
            .with_detail(error.to_string())
    }
}

/// Keeps `detail` inside the byte budget without splitting a UTF-8 character.
fn cap_detail(mut detail: String) -> String {
    if detail.len() <= MAX_DETAIL_BYTES {
        return detail;
    }

    let mut end = MAX_DETAIL_BYTES - TRUNCATION_MARKER.len();
    while !detail.is_char_boundary(end) {
        end -= 1;
    }

    detail.truncate(end);
    detail.push_str(TRUNCATION_MARKER);
    detail
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// Every code and its exact wire string, transcribed from §6.3 by hand: the
    /// test is the contract, not a re-derivation of the enum.
    const CODE_STRINGS: [(ErrorCode, &str); 24] = [
        (ErrorCode::ToolchainMissing, "toolchain_missing"),
        (
            ErrorCode::ToolchainVersionMismatch,
            "toolchain_version_mismatch",
        ),
        (ErrorCode::ToolchainProbeFailed, "toolchain_probe_failed"),
        (ErrorCode::AdbUnavailable, "adb_unavailable"),
        (ErrorCode::DeviceNotFound, "device_not_found"),
        (ErrorCode::DeviceUnauthorized, "device_unauthorized"),
        (ErrorCode::AbiUnsupported, "abi_unsupported"),
        (ErrorCode::ServerNotRunning, "server_not_running"),
        (ErrorCode::ServerVersionMismatch, "server_version_mismatch"),
        (ErrorCode::ServerPushFailed, "server_push_failed"),
        (ErrorCode::TargetNotFound, "target_not_found"),
        (ErrorCode::SpawnTimeout, "spawn_timeout"),
        (ErrorCode::SessionNotFound, "session_not_found"),
        (ErrorCode::SessionExited, "session_exited"),
        (ErrorCode::ScriptInvalid, "script_invalid"),
        (ErrorCode::ParamsInvalid, "params_invalid"),
        (ErrorCode::StorageCorrupt, "storage_corrupt"),
        (ErrorCode::StorageIo, "storage_io"),
        (ErrorCode::CodeshareUnreachable, "codeshare_unreachable"),
        (
            ErrorCode::CodeshareFingerprintMismatch,
            "codeshare_fingerprint_mismatch",
        ),
        (ErrorCode::DownloadFailed, "download_failed"),
        (ErrorCode::ChecksumMismatch, "checksum_mismatch"),
        (ErrorCode::Cancelled, "cancelled"),
        (ErrorCode::Internal, "internal"),
    ];

    /// Every recovery kind and its exact wire string.
    const RECOVERY_STRINGS: [(RecoveryKind, &str); 9] = [
        (RecoveryKind::Retry, "retry"),
        (RecoveryKind::Redetect, "redetect"),
        (RecoveryKind::StartServer, "start_server"),
        (RecoveryKind::FetchServer, "fetch_server"),
        (RecoveryKind::AttachInstead, "attach_instead"),
        (RecoveryKind::OpenSettings, "open_settings"),
        (RecoveryKind::ResetOverride, "reset_override"),
        (RecoveryKind::RunPreflight, "run_preflight"),
        (RecoveryKind::ReviewScript, "review_script"),
    ];

    fn wire_keys(value: &Value) -> Vec<String> {
        let Value::Object(fields) = value else {
            panic!("expected a JSON object, got {value}");
        };
        let mut keys: Vec<String> = fields.keys().cloned().collect();
        keys.sort_unstable();
        keys
    }

    #[test]
    fn all_24_error_codes_serialise_to_their_documented_strings() {
        assert_eq!(CODE_STRINGS.len(), 24);
        assert_eq!(ErrorCode::ALL.len(), 24);

        for (code, expected) in CODE_STRINGS {
            assert_eq!(code.as_str(), expected);
            let Ok(encoded) = serde_json::to_value(code) else {
                panic!("ErrorCode must serialise");
            };
            assert_eq!(encoded, Value::from(expected));
            assert!(
                ErrorCode::ALL.contains(&code),
                "{expected} is missing from ErrorCode::ALL"
            );
        }
    }

    #[test]
    fn every_error_code_appears_exactly_once_on_the_wire() {
        let mut seen = std::collections::BTreeSet::new();

        for (_, wire) in CODE_STRINGS {
            assert!(seen.insert(wire), "duplicate wire string {wire}");
        }

        assert_eq!(seen.len(), ErrorCode::ALL.len());
    }

    #[test]
    fn all_nine_recovery_kinds_serialise_to_their_documented_strings() {
        assert_eq!(RECOVERY_STRINGS.len(), 9);
        assert_eq!(RecoveryKind::ALL.len(), 9);

        for (kind, expected) in RECOVERY_STRINGS {
            assert_eq!(kind.as_str(), expected);
            let Ok(encoded) = serde_json::to_value(kind) else {
                panic!("RecoveryKind must serialise");
            };
            assert_eq!(encoded, Value::from(expected));
            assert!(
                RecoveryKind::ALL.contains(&kind),
                "{expected} is missing from RecoveryKind::ALL"
            );
            assert!(
                !kind.default_label().is_empty(),
                "{expected} needs a default label"
            );
        }
    }

    #[test]
    fn error_envelope_always_carries_the_five_camel_case_fields() {
        let error = AppError::new(ErrorCode::ToolchainMissing, "frida was not found")
            .with_detail("probed PATH, venv, conda, pipx")
            .with_recovery(RecoveryAction::new(RecoveryKind::OpenSettings).with_target("frida"));

        let Ok(encoded) = serde_json::to_value(&error) else {
            panic!("AppError must serialise");
        };

        assert_eq!(
            wire_keys(&encoded),
            ["code", "detail", "message", "recovery", "retryable"]
        );
        assert_eq!(encoded["code"], json!("toolchain_missing"));
        assert_eq!(encoded["message"], json!("frida was not found"));
        assert_eq!(encoded["detail"], json!("probed PATH, venv, conda, pipx"));
        assert_eq!(encoded["retryable"], json!(false));
        assert_eq!(
            encoded["recovery"],
            json!({
                "kind": "open_settings",
                "label": "Open settings",
                "target": "frida",
            })
        );
    }

    #[test]
    fn absent_detail_and_recovery_serialise_as_null_not_missing() {
        let error = AppError::new(ErrorCode::Cancelled, "cancelled by the user");

        let Ok(encoded) = serde_json::to_value(&error) else {
            panic!("AppError must serialise");
        };

        assert_eq!(
            wire_keys(&encoded),
            ["code", "detail", "message", "recovery", "retryable"]
        );
        assert_eq!(encoded["detail"], Value::Null);
        assert_eq!(encoded["recovery"], Value::Null);
        assert_eq!(encoded["retryable"], json!(true));
    }

    #[test]
    fn detail_at_exactly_the_cap_is_kept_verbatim() {
        let detail = "x".repeat(MAX_DETAIL_BYTES);

        let error = AppError::new(ErrorCode::Internal, "boom").with_detail(&detail);

        assert_eq!(error.detail.as_deref(), Some(detail.as_str()));
    }

    #[test]
    fn detail_over_the_cap_is_truncated_to_the_byte_budget() {
        let error = AppError::new(ErrorCode::Internal, "boom").with_detail("y".repeat(10_000));
        let detail = error.detail.expect("detail is present");

        assert_eq!(detail.len(), MAX_DETAIL_BYTES);
        assert!(detail.ends_with("..."));
    }

    #[test]
    fn truncation_never_splits_a_multibyte_character() {
        // 3-byte characters straddle every byte boundary a naive cut would take.
        let detail = "错".repeat(2_000);
        assert_eq!(detail.len(), 6_000);

        let error = AppError::new(ErrorCode::Internal, "boom").with_detail(detail);
        let truncated = error.detail.expect("detail is present");

        assert!(truncated.len() <= MAX_DETAIL_BYTES);
        assert!(truncated.ends_with("..."));
        // A split character would leave a replacement character behind.
        assert!(!truncated.contains('\u{fffd}'));
        let text = truncated.trim_end_matches('.');
        assert_eq!(text.chars().count(), text.len() / 3);
    }

    #[test]
    fn detail_that_ends_on_a_boundary_is_cut_exactly_once() {
        let detail = format!("{}错错", "a".repeat(MAX_DETAIL_BYTES - 2));

        let error = AppError::new(ErrorCode::Internal, "boom").with_detail(detail);
        let truncated = error.detail.expect("detail is present");

        assert!(truncated.len() <= MAX_DETAIL_BYTES);
        assert!(truncated.ends_with("..."));
        assert!(!truncated.contains('错'), "a partial character leaked in");
    }

    #[test]
    fn display_uses_the_user_facing_message() {
        let error = AppError::new(ErrorCode::DeviceUnauthorized, "device not authorised");

        assert_eq!(error.to_string(), "device not authorised");
    }

    #[test]
    fn io_failures_map_to_storage_io_with_a_retryable_envelope() {
        let io_error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");

        let error = AppError::from(io_error);

        assert_eq!(error.code, ErrorCode::StorageIo);
        assert_eq!(error.detail.as_deref(), Some("access denied"));
        assert!(error.retryable);
        assert_eq!(
            error.recovery.map(|action| action.kind),
            Some(RecoveryKind::Retry)
        );
    }

    #[test]
    fn recovery_defaults_are_named_for_the_code_that_produced_them() {
        assert_eq!(
            AppError::new(ErrorCode::ServerNotRunning, "server not running")
                .recovery
                .map(|action| action.kind),
            Some(RecoveryKind::StartServer)
        );
        assert_eq!(
            AppError::new(ErrorCode::Cancelled, "cancelled").recovery,
            None
        );
        assert_eq!(
            AppError::new(ErrorCode::ScriptInvalid, "bad script")
                .recovery
                .map(|action| action.kind),
            Some(RecoveryKind::ReviewScript)
        );
    }

    #[test]
    fn toolchain_helper_names_the_tool_in_message_and_recovery_target() {
        let error = AppError::toolchain_missing("frida");

        assert_eq!(error.code, ErrorCode::ToolchainMissing);
        assert!(error.message.contains("frida"), "{}", error.message);
        let recovery = error.recovery.expect("a recovery action is attached");
        assert_eq!(recovery.kind, RecoveryKind::OpenSettings);
        assert_eq!(recovery.target.as_deref(), Some("frida"));
        assert!(!error.retryable);
    }

    #[test]
    fn device_and_session_helpers_target_the_identifier_they_were_given() {
        let device = AppError::device_not_found("R58M1234AB");
        assert_eq!(device.code, ErrorCode::DeviceNotFound);
        assert!(device.retryable);
        assert_eq!(
            device.recovery.and_then(|action| action.target),
            Some("R58M1234AB".to_owned())
        );

        let session = AppError::session_not_found("s-42");
        assert_eq!(session.code, ErrorCode::SessionNotFound);
        assert_eq!(
            session.recovery.map(|action| action.kind),
            Some(RecoveryKind::Retry)
        );
        assert!(session.message.contains("s-42"), "{}", session.message);
    }
}
