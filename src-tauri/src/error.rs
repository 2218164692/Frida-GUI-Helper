//! Errors that cross the Tauri IPC boundary.
//!
//! A command never returns a raw backend error: every failure is converted into
//! an [`AppError`] whose `code` is a stable, machine-readable string and whose
//! `message` is already safe to display. `detail` and recovery actions arrive in
//! M1 together with the modules that can produce them.

use serde::Serialize;
use thiserror::Error;

/// Stable, string-serialised error codes.
///
/// The variant set grows one M1 module at a time; `internal` is the fallback the
/// command wrapper uses when nothing more specific is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// An unexpected failure with no more specific classification.
    Internal,
}

/// A typed, serialisable error returned by every command.
///
/// Serialises as `{ "code": "internal", "message": "…" }`. Codes are part of the
/// IPC contract: the frontend switches on `code`, never on `message` text.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize)]
#[error("{message}")]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    /// Stable classification the frontend can act on.
    pub code: ErrorCode,
    /// User-facing description, already redacted.
    pub message: String,
}

impl AppError {
    /// Builds an [`ErrorCode::Internal`] error from any displayable message.
    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Internal,
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn serialises_code_and_message_with_a_stable_code_string() {
        let error = AppError::internal("unexpected state");

        let Ok(encoded) = serde_json::to_value(&error) else {
            panic!("AppError must serialise");
        };

        assert_eq!(
            encoded,
            json!({ "code": "internal", "message": "unexpected state" })
        );
    }

    #[test]
    fn display_uses_the_user_facing_message() {
        let error = AppError::internal("device not authorised");

        assert_eq!(error.to_string(), "device not authorised");
    }
}
