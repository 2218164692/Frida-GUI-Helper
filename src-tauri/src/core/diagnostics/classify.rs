//! The diagnostic rule table (docs/ARCHITECTURE.md §4.7).
//!
//! Frida and ADB report most failures as free text on stderr, and the text is
//! the same for a dozen different causes: a spawn that never signalled, a jailed
//! Android build that needs a Gadget, a server that died mid-session, a version
//! skew, a missing process, a device that went away. This module owns the one
//! table that turns that text into a cause the workbench can explain and an
//! action the user can press, so no caller invents its own matching.
//!
//! Two properties matter:
//!
//! - **Ordered.** The first rule that matches wins, and the table is ordered
//!   from most specific to most general, so `failed to spawn … timed out` is a
//!   spawn timeout rather than a generic error.
//! - **Quiet.** Text with no known signature yields [`None`]. A classifier that
//!   guessed would attach a recovery hint to a healthy run.

use serde::Serialize;

use crate::error::{RecoveryAction, RecoveryKind};

/// A recognised class of Frida/ADB failure.
///
/// Codes are part of the IPC contract (`diagnostics_classify`, `app:log`
/// findings): adding a variant is additive, renaming one is breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiagnosticCode {
    /// The target did not become ready inside Frida's spawn deadline.
    SpawnTimeout,
    /// The device needs a Gadget because the server cannot inject there.
    GadgetRequired,
    /// The transport to the device-side server broke mid-session.
    EarlyEndOfStream,
    /// `su`, the shell, or a pushed file was refused.
    PermissionDenied,
    /// The desktop CLI and the device server speak different Frida generations.
    ProtocolMismatch,
    /// The attach handshake never completed inside Frida's transport deadline.
    TransportTimeout,
    /// The desktop CLI and the device server disagree on the version.
    VersionMismatch,
    /// The attach target is not running (or not the process that was named).
    AttachTargetMissing,
    /// The device is gone, offline, unauthorized, or unreachable.
    DeviceUnavailable,
    /// A forwarding or server port is already taken.
    PortBusy,
    /// The injected script threw at runtime.
    ScriptError,
}

impl DiagnosticCode {
    /// Every code, in rule order.
    pub const ALL: [Self; 11] = [
        Self::SpawnTimeout,
        Self::ProtocolMismatch,
        Self::TransportTimeout,
        Self::GadgetRequired,
        Self::EarlyEndOfStream,
        Self::PermissionDenied,
        Self::VersionMismatch,
        Self::AttachTargetMissing,
        Self::DeviceUnavailable,
        Self::PortBusy,
        Self::ScriptError,
    ];

    /// The exact string this code serialises to.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SpawnTimeout => "spawn-timeout",
            Self::ProtocolMismatch => "protocol-mismatch",
            Self::TransportTimeout => "transport-timeout",
            Self::GadgetRequired => "gadget-required",
            Self::EarlyEndOfStream => "early-end-of-stream",
            Self::PermissionDenied => "permission-denied",
            Self::VersionMismatch => "version-mismatch",
            Self::AttachTargetMissing => "attach-target-missing",
            Self::DeviceUnavailable => "device-unavailable",
            Self::PortBusy => "port-busy",
            Self::ScriptError => "script-error",
        }
    }
}

/// One classified failure: what happened, why, and what to do about it.
///
/// This is the `DiagnosticFinding` shape the frontend mirrors; every field is
/// user-facing text except `code` and `recovery`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticFinding {
    /// Stable classification the UI switches on.
    pub code: DiagnosticCode,
    /// Short headline for the recovery bar.
    pub title: String,
    /// Why this happens, in one sentence.
    pub reason: String,
    /// The concrete next step, in one sentence.
    pub action: String,
    /// The button the workbench renders next to the message.
    pub recovery: RecoveryAction,
    /// Whether the suggested action can plausibly resolve the failure.
    pub recoverable: bool,
}

/// One row of the rule table.
///
/// `requires_all` must every appear; `requires_any` needs at least one (an empty
/// slice always passes). Patterns are lowercase, because the haystack is.
struct Rule {
    code: DiagnosticCode,
    requires_all: &'static [&'static str],
    requires_any: &'static [&'static str],
    title: &'static str,
    reason: &'static str,
    action: &'static str,
    recovery: RecoveryKind,
    /// Optional subject the recovery button acts on, e.g. `toolchain`.
    recovery_target: Option<&'static str>,
}

/// The table, most specific first.
const RULES: &[Rule] = &[
    Rule {
        code: DiagnosticCode::ProtocolMismatch,
        requires_any: &[
            "protocolerror",
            "protocol error",
            "major versions match",
            "major version mismatch",
        ],
        requires_all: &[],
        title: "Frida major version mismatch",
        reason: "The desktop Frida CLI and the device-side server are different Frida major \
                 versions, so every message between them is one the other cannot parse.",
        action: "Install a frida-server whose major version matches the desktop CLI in Settings \
                 → Toolchain, or install the CLI that matches the server, then run pre-flight \
                 again.",
        recovery: RecoveryKind::OpenSettings,
        recovery_target: Some("toolchain"),
    },
    Rule {
        code: DiagnosticCode::TransportTimeout,
        requires_any: &["timeout was reached", "transporterror: timeout"],
        requires_all: &[],
        title: "Target timed out during attach",
        reason: "The transport never completed the attach handshake: on iOS a backgrounded app \
                 is suspended, so there is no live runtime to reach, and on Android a hung \
                 process answers nothing.",
        action: "Bring the app to the foreground and attach again, or use Spawn mode so Frida \
                 starts it and attaches before it can be suspended.",
        recovery: RecoveryKind::Retry,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::SpawnTimeout,
        requires_all: &["failed to spawn", "timed out"],
        requires_any: &[],
        title: "Spawn timed out",
        reason: "The target never signalled readiness inside Frida's spawn deadline, which a boot \
                 restriction, a hung app, or early anti-debug code causes.",
        action: "Start the app by hand, wait for its first screen, then switch to Attach; check \
                 logcat for a crash or an ANR.",
        recovery: RecoveryKind::AttachInstead,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::GadgetRequired,
        requires_all: &["need gadget to attach on jailed android"],
        requires_any: &[],
        title: "No frida-server on the device",
        reason: "Frida treats this Android target as un-injectable, which means the server is not \
                 running, the wrong endpoint was reached, or the device cannot host it.",
        action: "Check server state, version, and ABI, start it as root, then re-run the smoke \
                 test.",
        recovery: RecoveryKind::StartServer,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::EarlyEndOfStream,
        requires_all: &["unexpected early end-of-stream"],
        requires_any: &[],
        title: "Frida connection dropped",
        reason:
            "The link between the CLI and the device-side server or the target broke: a server \
                 crash, an OS incompatibility, anti-Frida code, or the target exiting.",
        action: "Refresh the server status and export a diagnostic bundle; if only Spawn fails, \
                 start the app by hand and Attach instead.",
        recovery: RecoveryKind::RunPreflight,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::PermissionDenied,
        requires_any: &["permission denied", "operation not permitted"],
        requires_all: &[],
        title: "Permission denied",
        reason: "ADB shell, `su`, or a pushed file lacks the privilege this operation needs.",
        action: "Accept the ADB host key, grant shell superuser rights in the root manager, and \
                 confirm frida-server is `chmod 755`.",
        recovery: RecoveryKind::RunPreflight,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::VersionMismatch,
        requires_any: &[
            "version mismatch",
            "major versions must match",
            "server version does not match",
        ],
        requires_all: &[],
        title: "Frida version mismatch",
        reason:
            "The desktop Frida CLI and the device-side frida-server are not version compatible.",
        action: "Use a frida-server that exactly matches the CLI version and the device ABI, then \
                 stop the old process and start the new one.",
        recovery: RecoveryKind::FetchServer,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::AttachTargetMissing,
        requires_any: &[
            "unable to find process with name",
            "unable to find process with id",
            "process not found",
            "failed to attach: unable to find",
        ],
        requires_all: &[],
        title: "Attach target is not running",
        reason: "No live process matches the PID, name, or package that was selected.",
        action: "Refresh the process list, start the app, then pick the process again — or use \
                 Spawn.",
        recovery: RecoveryKind::RunPreflight,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::DeviceUnavailable,
        requires_any: &[
            "device not found",
            "device offline",
            "device unauthorized",
            "no devices/emulators found",
            "unable to connect to remote frida-server",
        ],
        title: "Device is unavailable",
        reason: "ADB or Frida cannot reach the selected device right now.",
        action: "Reconnect USB or Wi-Fi, approve the host key on the device, then refresh the \
                 device list.",
        recovery: RecoveryKind::Redetect,
        recovery_target: None,
        requires_all: &[],
    },
    Rule {
        code: DiagnosticCode::PortBusy,
        requires_any: &[
            "address already in use",
            "unable to bind",
            "failed to bind",
            "cannot bind",
        ],
        requires_all: &[],
        title: "Port already in use",
        reason: "The forwarding or server port Frida needs is held by another process, often a \
                 previous run that did not exit.",
        action: "Stop the stale session or forwarding rule, then retry.",
        recovery: RecoveryKind::Retry,
        recovery_target: None,
    },
    Rule {
        code: DiagnosticCode::ScriptError,
        requires_any: &[
            "referenceerror",
            "typeerror",
            "syntaxerror",
            "classnotfoundexception",
            "nosuchmethodexception",
            "is not a function",
        ],
        requires_all: &[],
        title: "The script threw at runtime",
        reason: "The injected script reached an API or a class the target does not provide.",
        action: "Review the offending line against the Frida version and the target's classes, \
                 then inject again.",
        recovery: RecoveryKind::ReviewScript,
        recovery_target: None,
    },
];

/// Classifies one log line or failure message.
///
/// `source` is the producer (`frida`, `adb`, `session`) and is matched together
/// with `message`, because some signatures only appear in one of them. The match
/// is case-insensitive; unmatched text yields [`None`], never a guess.
#[must_use]
pub fn classify(source: &str, message: &str) -> Option<DiagnosticFinding> {
    let haystack = format!("{source}\n{message}").to_lowercase();
    let haystack = haystack.trim();
    if haystack.is_empty() {
        return None;
    }

    RULES
        .iter()
        .find(|rule| matches(rule, haystack))
        .map(finding_for)
}

fn matches(rule: &Rule, haystack: &str) -> bool {
    rule.requires_all
        .iter()
        .all(|pattern| haystack.contains(pattern))
        && (rule.requires_any.is_empty()
            || rule
                .requires_any
                .iter()
                .any(|pattern| haystack.contains(pattern)))
}

fn finding_for(rule: &Rule) -> DiagnosticFinding {
    DiagnosticFinding {
        code: rule.code,
        title: rule.title.to_owned(),
        reason: rule.reason.to_owned(),
        action: rule.action.to_owned(),
        recovery: match rule.recovery_target {
            Some(target) => RecoveryAction::new(rule.recovery).with_target(target),
            None => RecoveryAction::new(rule.recovery),
        },
        recoverable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One realistic fixture per class, taken from Frida and ADB stderr.
    const FIXTURES: [(&str, DiagnosticCode, &str); 7] = [
        (
            "frida",
            DiagnosticCode::SpawnTimeout,
            "Failed to spawn: unexpectedly timed out while waiting for signal from process with PID \
             1775",
        ),
        (
            "frida",
            DiagnosticCode::GadgetRequired,
            "Failed to attach: need Gadget to attach on jailed Android; its usefulness would be \
             pretty limited",
        ),
        (
            "frida",
            DiagnosticCode::EarlyEndOfStream,
            "Failed to attach: unexpected early end-of-stream",
        ),
        (
            "adb",
            DiagnosticCode::PermissionDenied,
            "adb: error: failed to copy 'frida-server' to '/data/local/tmp/frida-server': remote \
             Permission denied",
        ),
        (
            "frida",
            DiagnosticCode::VersionMismatch,
            "Failed to load script: Error: major versions must match: server 16.7.19, client \
             17.2.0",
        ),
        (
            "frida",
            DiagnosticCode::AttachTargetMissing,
            "Failed to attach: unable to find process with name 'com.example.app'",
        ),
        (
            "adb",
            DiagnosticCode::DeviceUnavailable,
            "adb: device offline: device R58M12ABCDE is offline",
        ),
    ];

    #[test]
    fn every_required_class_is_recognised_from_real_stderr() {
        for (source, code, message) in FIXTURES {
            let finding = classify(source, message).unwrap_or_else(|| {
                panic!("{} fixture went unrecognised: {message}", code.as_str())
            });
            assert_eq!(finding.code, code, "fixture: {message}");
        }
    }

    #[test]
    fn a_finding_carries_explanation_recovery_and_is_recoverable() {
        let finding = classify("frida", "Failed to attach: unexpected early end-of-stream")
            .expect("the fixture is classified");

        assert_eq!(finding.code, DiagnosticCode::EarlyEndOfStream);
        assert!(!finding.title.is_empty());
        assert!(!finding.reason.is_empty());
        assert!(finding.action.len() > finding.title.len());
        assert!(finding.recoverable);
        assert_eq!(finding.recovery.kind, RecoveryKind::RunPreflight);
        assert!(!finding.recovery.label.is_empty());
        assert_eq!(finding.recovery.target, None);
    }

    #[test]
    fn the_recovery_hint_matches_the_cause() {
        let cases = [
            ("Failed to spawn: timed out", RecoveryKind::AttachInstead),
            (
                "need Gadget to attach on jailed Android",
                RecoveryKind::StartServer,
            ),
            ("su: permission denied", RecoveryKind::RunPreflight),
            ("major versions must match", RecoveryKind::FetchServer),
            ("adb: device unauthorized", RecoveryKind::Redetect),
            (
                "adb forward: cannot bind listener: Address already in use",
                RecoveryKind::Retry,
            ),
            (
                "Error: ReferenceError: Java is not defined",
                RecoveryKind::ReviewScript,
            ),
        ];

        for (message, expected) in cases {
            let finding = classify("frida", message).expect(message);
            assert_eq!(finding.recovery.kind, expected, "message: {message}");
        }
    }

    #[test]
    fn the_two_additional_classes_are_recognised() {
        let busy = classify(
            "adb",
            "adb: error: cannot bind listener: Address already in use",
        )
        .expect("a busy port is classified");
        assert_eq!(busy.code, DiagnosticCode::PortBusy);

        let script = classify("frida", "Error: ReferenceError: Java is not defined")
            .expect("a script error is classified");
        assert_eq!(script.code, DiagnosticCode::ScriptError);
    }

    #[test]
    fn healthy_output_is_never_classified() {
        for (source, message) in [
            ("frida", "Connected to Android device"),
            ("frida", "[Remote::com.example] Script loaded"),
            ("adb", "List of devices attached"),
            ("system", "diagnostic bundle exported"),
            ("", ""),
            ("   ", "\n\t"),
        ] {
            assert_eq!(
                classify(source, message),
                None,
                "false positive on: {message:?}"
            );
        }
    }

    #[test]
    fn the_source_participates_in_the_match() {
        // `device offline` only in the source is still a device failure.
        let finding = classify("adb: device offline", "push failed").expect("matched via source");
        assert_eq!(finding.code, DiagnosticCode::DeviceUnavailable);
    }

    #[test]
    fn matching_is_case_insensitive_and_order_is_specific_first() {
        assert_eq!(
            classify("frida", "FAILED TO SPAWN: UNEXPECTEDLY TIMED OUT").map(|f| f.code),
            Some(DiagnosticCode::SpawnTimeout)
        );
        // A spawn timeout also ends the stream; the specific rule wins.
        assert_eq!(
            classify(
                "frida",
                "Failed to spawn: timed out\nunexpected early end-of-stream"
            )
            .map(|f| f.code),
            Some(DiagnosticCode::SpawnTimeout)
        );
    }

    #[test]
    fn a_protocol_generation_mismatch_names_the_fix_and_opens_the_toolchain() {
        for message in [
            "Failed to communicate with remote frida-server; please ensure that major versions \
             match and that the remote Frida has the feature you are trying to use",
            "Failed to load script: Error: ProtocolError: invalid message type",
            "frida.ProtocolError: unable to communicate with the device",
        ] {
            let finding = classify("frida", message)
                .unwrap_or_else(|| panic!("unrecognised mismatch: {message}"));

            assert_eq!(finding.code, DiagnosticCode::ProtocolMismatch, "{message}");
            assert!(
                finding.title.to_lowercase().contains("version mismatch")
                    && finding.reason.to_lowercase().contains("major"),
                "the summary must name the major-version mismatch: {}",
                finding.reason
            );
            assert_eq!(finding.recovery.kind, RecoveryKind::OpenSettings);
            assert_eq!(finding.recovery.target.as_deref(), Some("toolchain"));
            assert!(finding.recoverable);
        }
    }

    #[test]
    fn an_attach_timeout_explains_the_ios_suspension_and_offers_a_retry() {
        for message in [
            "TransportError: timeout was reached",
            "frida.TransportError: timeout was reached",
        ] {
            let finding = classify("frida", message)
                .unwrap_or_else(|| panic!("unrecognised timeout: {message}"));

            assert_eq!(finding.code, DiagnosticCode::TransportTimeout, "{message}");
            assert!(
                finding.reason.contains("backgrounded app") && finding.reason.contains("suspended"),
                "the reason must explain the iOS suspension: {}",
                finding.reason
            );
            assert!(
                finding.action.contains("foreground") && finding.action.contains("Spawn"),
                "the action must name both ways out: {}",
                finding.action
            );
            assert_eq!(finding.recovery.kind, RecoveryKind::Retry);
        }
    }

    #[test]
    fn a_spawn_timeout_is_still_reported_as_a_spawn_timeout() {
        // The two timeouts are different bugs with different fixes, so the more
        // specific rule must win even though both mention a deadline.
        let finding = classify(
            "frida",
            "Failed to spawn: unexpectedly timed out while waiting for signal from process",
        )
        .expect("classified");

        assert_eq!(finding.code, DiagnosticCode::SpawnTimeout);
        assert_eq!(finding.recovery.kind, RecoveryKind::AttachInstead);
    }

    #[test]
    fn every_code_declares_its_wire_name_once() {
        let mut names: Vec<&str> = DiagnosticCode::ALL
            .iter()
            .map(|code| code.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), DiagnosticCode::ALL.len());
        assert!(names.contains(&"spawn-timeout"));
        assert!(names.contains(&"device-unavailable"));
    }

    #[test]
    fn the_finding_serialises_with_camel_case_fields() {
        let finding = classify("frida", "adb: device offline").expect("classified");
        let value = serde_json::to_value(&finding).expect("serialises");

        assert_eq!(value["code"], "device-unavailable");
        assert!(value["title"].is_string());
        assert!(value["reason"].is_string());
        assert!(value["action"].is_string());
        assert_eq!(value["recoverable"], true);
        assert_eq!(value["recovery"]["kind"], "redetect");
        assert!(value["recovery"]["label"].is_string());
    }
}
