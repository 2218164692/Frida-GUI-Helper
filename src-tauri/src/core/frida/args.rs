//! Request validation and Frida CLI argument construction.
//!
//! The argument vector is the whole contract with the CLI, so it is built in one
//! place and never assembled by a caller: `-D` for the device, `-f` for a spawn,
//! `-p`/`-N`/`-n` for the three attach target kinds, and `-l` for the script.
//!
//! Every rejection here happens **before** a process exists and before a temp
//! script is written, so an invalid request can never leave a file or a child
//! behind (docs/ARCHITECTURE.md §6.1).

use std::ffi::OsString;
use std::path::Path;

use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};

use super::{InjectMode, StartRequest, TargetKind};

/// Trims the request and rejects anything the CLI cannot be asked to do.
///
/// The script source itself is kept byte for byte: whitespace and comments are
/// part of a valid script, and `@frida-gui` rendering must see the original text.
pub(super) fn normalize(mut request: StartRequest) -> Result<StartRequest, AppError> {
    request.serial = request.serial.trim().to_owned();
    if request.serial.is_empty() {
        return Err(AppError::new(
            ErrorCode::DeviceNotFound,
            "No Android device is selected: every session needs an explicit serial",
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::Redetect)));
    }

    request.target = request.target.trim().to_owned();
    if request.target.is_empty() {
        return Err(
            AppError::new(ErrorCode::TargetNotFound, "No Frida target is selected")
                .with_recovery(RecoveryAction::new(RecoveryKind::AttachInstead)),
        );
    }

    if request.script_source.trim().is_empty() {
        return Err(
            AppError::new(ErrorCode::ScriptInvalid, "The script is empty")
                .with_recovery(RecoveryAction::new(RecoveryKind::ReviewScript)),
        );
    }

    request.script_name = if request.script_name.trim().is_empty() {
        "custom-script".to_owned()
    } else {
        request.script_name.trim().to_owned()
    };

    if request.mode == InjectMode::Spawn && request.target_kind == TargetKind::Pid {
        return Err(AppError::new(
            ErrorCode::TargetNotFound,
            "A running pid cannot be spawned: attach to it instead",
        )
        .with_recovery(
            RecoveryAction::new(RecoveryKind::AttachInstead).with_target(request.target.clone()),
        ));
    }

    Ok(request)
}

/// Builds the argument vector for one session.
///
/// `-D` is always present: the interface rejects an empty serial first, so the
/// CLI can never fall back to "the only attached device".
pub(super) fn build_args(request: &StartRequest, script: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::with_capacity(8);

    args.push(OsString::from("-D"));
    args.push(OsString::from(&request.serial));

    match request.mode {
        InjectMode::Spawn => {
            args.push(OsString::from("-f"));
            args.push(OsString::from(&request.target));
        }
        InjectMode::Attach => {
            let flag = match request.target_kind {
                TargetKind::Pid => "-p",
                TargetKind::Package => "-N",
                TargetKind::Name => "-n",
            };
            args.push(OsString::from(flag));
            args.push(OsString::from(&request.target));
        }
    }

    args.push(OsString::from("-l"));
    args.push(script.as_os_str().to_owned());

    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn request(mode: InjectMode, kind: TargetKind, target: &str) -> StartRequest {
        StartRequest {
            serial: " R58M1234AB ".to_owned(),
            mode,
            target_kind: kind,
            target: target.to_owned(),
            script_name: String::new(),
            script_source: "console.log('hi');".to_owned(),
            values: BTreeMap::new(),
        }
    }

    fn flat(args: Vec<OsString>) -> Vec<String> {
        args.into_iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn spawn_uses_f_and_attach_uses_the_target_kind_flag() {
        let script = PathBuf::from("/tmp/hook.js");
        let spawn = normalize(request(
            InjectMode::Spawn,
            TargetKind::Package,
            "com.example.app",
        ))
        .expect("a spawn request is valid");

        assert_eq!(
            flat(build_args(&spawn, &script)),
            [
                "-D",
                "R58M1234AB",
                "-f",
                "com.example.app",
                "-l",
                "/tmp/hook.js"
            ]
        );

        for (kind, flag) in [
            (TargetKind::Pid, "-p"),
            (TargetKind::Package, "-N"),
            (TargetKind::Name, "-n"),
        ] {
            let attach = normalize(request(InjectMode::Attach, kind, "target"))
                .expect("an attach request is valid");
            let args = flat(build_args(&attach, &script));
            assert_eq!(
                args,
                ["-D", "R58M1234AB", flag, "target", "-l", "/tmp/hook.js"]
            );
        }
    }

    #[test]
    fn normalization_trims_the_serial_target_and_script_name() {
        let normalized = normalize(request(InjectMode::Attach, TargetKind::Name, "  foo "))
            .expect("the request is valid");

        assert_eq!(normalized.serial, "R58M1234AB");
        assert_eq!(normalized.target, "foo");
        assert_eq!(normalized.script_name, "custom-script");
    }

    #[test]
    fn an_empty_serial_target_or_script_is_refused_with_an_actionable_code() {
        let mut blank_serial = request(InjectMode::Attach, TargetKind::Name, "foo");
        blank_serial.serial = "   ".to_owned();
        assert_eq!(
            normalize(blank_serial)
                .expect_err("a serial is required")
                .code,
            ErrorCode::DeviceNotFound
        );

        let blank_target = request(InjectMode::Attach, TargetKind::Name, "  ");
        assert_eq!(
            normalize(blank_target)
                .expect_err("a target is required")
                .code,
            ErrorCode::TargetNotFound
        );

        let mut blank_script = request(InjectMode::Attach, TargetKind::Name, "foo");
        blank_script.script_source = "  \n\t ".to_owned();
        assert_eq!(
            normalize(blank_script)
                .expect_err("a script is required")
                .code,
            ErrorCode::ScriptInvalid
        );
    }

    #[test]
    fn spawning_a_pid_is_refused_with_the_attach_instead_recovery() {
        let error = normalize(request(InjectMode::Spawn, TargetKind::Pid, "1234"))
            .expect_err("a pid cannot be spawned");

        assert_eq!(error.code, ErrorCode::TargetNotFound);
        assert_eq!(
            error.recovery.map(|action| action.kind),
            Some(RecoveryKind::AttachInstead)
        );
    }

    #[test]
    fn a_spawn_needs_a_package_or_a_name() {
        for kind in [TargetKind::Package, TargetKind::Name] {
            assert!(normalize(request(InjectMode::Spawn, kind, "com.example.app")).is_ok());
        }
    }
}
