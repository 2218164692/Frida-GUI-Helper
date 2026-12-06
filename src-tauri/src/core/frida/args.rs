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

use serde_json::json;

use crate::core::adb::validate_remote_host;
use crate::core::storage::{DEFAULT_GADGET_HOST, DEFAULT_GADGET_TARGET};
use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};

use super::{InjectMode, StartRequest, TargetKind};

/// The runtimes `frida` accepts for `--runtime`, and the only ones the bridge
/// can configure.
const RUNTIMES: [&str; 2] = ["qjs", "v8"];

/// Trims the request and rejects anything the CLI cannot be asked to do.
///
/// The script source itself is kept byte for byte: whitespace and comments are
/// part of a valid script, and `@frida-gui` rendering must see the original text.
pub(super) fn normalize(mut request: StartRequest) -> Result<StartRequest, AppError> {
    request.serial = request.serial.trim().to_owned();
    request.remote_host = normalize_remote_host(request.remote_host)?;
    request.token = normalize_token(request.token)?;

    if request.is_gadget {
        normalize_gadget(&mut request)?;
    }

    // A remote session has no USB serial. Filing it under `remote:<host>` keeps
    // every consumer — the registry, `active_for_target`, the tab, the log key —
    // working without a second identity, and keeps the CLI from ever falling back
    // to "the only attached device".
    if let Some(host) = request.remote_host.as_deref() {
        if request.serial.is_empty() {
            request.serial = format!("remote:{host}");
        }
    }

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

    request.extra_args = request
        .extra_args
        .into_iter()
        .map(|argument| argument.trim().to_owned())
        .filter(|argument| !argument.is_empty())
        .collect();

    // `Command::env` panics on a NUL, and a key containing `=` is unrepresentable
    // in the environment block on Windows. Dropping the entry is the one choice
    // that cannot panic in a `start` an async worker is running.
    request.env = request
        .env
        .into_iter()
        .map(|(key, value)| (key.trim().to_owned(), value))
        .filter(|(key, value)| {
            !key.is_empty() && !key.contains(['=', '\0']) && !value.contains('\0')
        })
        .collect();

    Ok(request)
}

/// Applies the defaults and refusals a `frida-gadget` request implies.
///
/// A gadget is the one transport with no spawn: it is already inside the running
/// app, so `-f` would ask the CLI to start a second copy that the gadget is not
/// attached to. Everything else is a default rather than a requirement — the
/// loopback endpoint, the `Gadget` process name, and a display serial — because
/// a caller that picked Gadget mode has already told us what it means.
fn normalize_gadget(request: &mut StartRequest) -> Result<(), AppError> {
    if request.remote_host.is_none() {
        request.remote_host = Some(DEFAULT_GADGET_HOST.to_owned());
    }

    if request.mode == InjectMode::Spawn {
        return Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "Frida Gadget does not support spawn mode: attach to the running Gadget process instead",
        )
        .with_recovery(
            RecoveryAction::new(RecoveryKind::AttachInstead)
                .with_target(DEFAULT_GADGET_TARGET),
        ));
    }

    if request.target.trim().is_empty() {
        request.target = DEFAULT_GADGET_TARGET.to_owned();
        request.target_kind = TargetKind::Name;
    }

    if request.serial.is_empty() {
        if let Some(host) = request.remote_host.as_deref() {
            request.serial = format!("gadget:{host}");
        }
    }

    Ok(())
}

/// Trims a remote endpoint and validates it, mapping an empty value to `None`.
fn normalize_remote_host(host: Option<String>) -> Result<Option<String>, AppError> {
    match host.map(|host| host.trim().to_owned()) {
        Some(host) if !host.is_empty() => validate_remote_host(&host).map(Some),
        _ => Ok(None),
    }
}

/// Trims a remote token and refuses one a child process cannot carry.
///
/// A NUL, a newline, or a carriage return cannot be handed to the CLI as an
/// argument at all, and silently dropping those characters would send a
/// different secret than the user pasted.
fn normalize_token(token: Option<String>) -> Result<Option<String>, AppError> {
    let Some(token) = token.map(|token| token.trim().to_owned()) else {
        return Ok(None);
    };

    if token.is_empty() {
        return Ok(None);
    }

    if token.contains(['\0', '\n', '\r']) {
        return Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "The remote frida-server token cannot contain a NUL or a line break",
        ));
    }

    Ok(Some(token))
}

/// Builds the argument vector for one session.
///
/// Exactly one transport flag is present: `-H <host>` for a remote server, or
/// `-D <serial>` for USB. The interface rejects an empty serial first, so the
/// CLI can never fall back to "the only attached device".
pub(super) fn build_args(request: &StartRequest, script: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::with_capacity(10);

    match request.remote_host.as_deref() {
        Some(host) => {
            args.push(OsString::from("-H"));
            args.push(OsString::from(host));
        }
        None => {
            args.push(OsString::from("-D"));
            args.push(OsString::from(&request.serial));
        }
    }

    // The token belongs to the connection, before the target: `frida` accepts it
    // in either position, and keeping it beside `-H` makes a captured argument
    // vector read as one connection block.
    if let Some(token) = request.token.as_deref() {
        args.push(OsString::from("--token"));
        args.push(OsString::from(token));
    }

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

    // Caller-supplied flags go last, exactly as they were given: a flag that
    // overrides an earlier one must be able to, which is why `frida` is not
    // reordered into a canonical form here.
    for argument in &request.extra_args {
        args.push(OsString::from(argument));
    }

    args
}

/// The `--runtime` value a set of extra flags selects, when the bridge can run
/// them all.
///
/// `Some(None)` means "no runtime was asked for, use Frida's default". `None`
/// means at least one flag is CLI-only, so the session must run through the CLI:
/// pretending to honour `--eternalize` in a runner that has no such concept would
/// be worse than falling back.
pub(super) fn bridge_runtime(extra_args: &[String]) -> Option<Option<String>> {
    let mut runtime: Option<String> = None;
    let mut index = 0;

    while index < extra_args.len() {
        let argument = extra_args[index].trim();

        if let Some(value) = argument.strip_prefix("--runtime=") {
            runtime = Some(runtime_value(value)?);
        } else if argument == "--runtime" {
            let value = extra_args.get(index + 1)?;
            runtime = Some(runtime_value(value)?);
            index += 1;
        } else {
            return None;
        }

        index += 1;
    }

    Some(runtime)
}

/// One runtime name, normalized, or `None` when Frida would reject it.
fn runtime_value(raw: &str) -> Option<String> {
    let value = raw.trim().to_ascii_lowercase();

    RUNTIMES.contains(&value.as_str()).then_some(value)
}

/// The arguments the Python interpreter receives to run the bridge: `-u` for
/// unbuffered UTF-8 frames, the materialised runner script, and its config path.
///
/// The runner reads the config, not the request, so a session's target and script
/// never appear on a command line a process listing would expose.
pub(super) fn bridge_args(runner: &Path, config: &Path) -> Vec<OsString> {
    vec![
        OsString::from("-u"),
        runner.as_os_str().to_owned(),
        config.as_os_str().to_owned(),
    ]
}

/// The JSON document the bridge runner reads.
///
/// Written as UTF-8 with `scriptPath` naming the materialised hook script: the
/// runner never receives the script text on its command line either.
pub(super) fn bridge_config(
    request: &StartRequest,
    script: &Path,
    runtime: Option<&str>,
) -> String {
    let mode = match request.mode {
        InjectMode::Spawn => "spawn",
        InjectMode::Attach => "attach",
    };
    let target_kind = match request.target_kind {
        TargetKind::Pid => "pid",
        TargetKind::Package => "package",
        TargetKind::Name => "name",
    };

    let config = json!({
        "serial": request.serial,
        "remoteHost": request.remote_host,
        "token": request.token,
        "mode": mode,
        "targetKind": target_kind,
        "target": request.target,
        "isGadget": request.is_gadget,
        "scriptPath": script.to_string_lossy(),
        "runtime": runtime,
    });

    // A document of strings and one optional string always serialises; the
    // fallback keeps a broken invariant from panicking a start.
    serde_json::to_string(&config).unwrap_or_else(|_| "{}".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn request(mode: InjectMode, kind: TargetKind, target: &str) -> StartRequest {
        StartRequest {
            serial: " R58M1234AB ".to_owned(),
            remote_host: None,
            token: None,
            mode,
            target_kind: kind,
            target: target.to_owned(),
            script_name: String::new(),
            script_source: "console.log('hi');".to_owned(),
            values: BTreeMap::new(),
            script_id: None,
            extra_args: Vec::new(),
            env: BTreeMap::new(),
            is_gadget: false,
            log_file: None,
            max_log_file_bytes: super::super::DEFAULT_MAX_LOG_FILE_BYTES,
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

    #[test]
    fn extra_args_are_trimmed_and_appended_verbatim_after_the_script() {
        let mut with_flags = request(InjectMode::Attach, TargetKind::Pid, "4242");
        with_flags.extra_args = vec![
            " --runtime=v8 ".to_owned(),
            String::new(),
            " --eternalize".to_owned(),
        ];
        let normalized = normalize(with_flags).expect("the request is valid");

        assert_eq!(normalized.extra_args, ["--runtime=v8", "--eternalize"]);

        let args = flat(build_args(&normalized, &PathBuf::from("/tmp/hook.js")));
        assert_eq!(
            args,
            [
                "-D",
                "R58M1234AB",
                "-p",
                "4242",
                "-l",
                "/tmp/hook.js",
                "--runtime=v8",
                "--eternalize"
            ]
        );
    }

    #[test]
    fn an_environment_entry_a_process_cannot_carry_is_dropped() {
        let mut with_env = request(InjectMode::Attach, TargetKind::Pid, "4242");
        with_env.env.insert("  ".to_owned(), "blank key".to_owned());
        with_env.env.insert("BAD=KEY".to_owned(), "x".to_owned());
        with_env.env.insert("NUL".to_owned(), "a\0b".to_owned());
        with_env
            .env
            .insert(" FRIDA_GUI_TEST ".to_owned(), "kept".to_owned());

        let normalized = normalize(with_env).expect("the request is valid");

        assert_eq!(
            normalized.env.into_iter().collect::<Vec<_>>(),
            [("FRIDA_GUI_TEST".to_owned(), "kept".to_owned())]
        );
    }

    #[test]
    fn only_runtime_flags_keep_the_bridge_eligible() {
        assert_eq!(bridge_runtime(&[]), Some(None));
        assert_eq!(
            bridge_runtime(&["--runtime=v8".to_owned()]),
            Some(Some("v8".to_owned()))
        );
        assert_eq!(
            bridge_runtime(&["--runtime".to_owned(), "QJS".to_owned()]),
            Some(Some("qjs".to_owned()))
        );
        assert_eq!(
            bridge_runtime(&["--runtime=qjs".to_owned(), "--runtime=v8".to_owned()]),
            Some(Some("v8".to_owned())),
            "the last runtime flag wins, as it does on the CLI"
        );

        for cli_only in [
            vec!["--eternalize".to_owned()],
            vec!["--runtime=v8".to_owned(), "--eternalize".to_owned()],
            vec!["--codeshare".to_owned(), "abc".to_owned()],
            vec!["--runtime=javascript".to_owned()],
            vec!["--runtime".to_owned()],
        ] {
            assert_eq!(bridge_runtime(&cli_only), None, "{cli_only:?}");
        }
    }

    #[test]
    fn a_remote_session_uses_h_and_files_itself_under_the_host() {
        let mut remote = request(InjectMode::Spawn, TargetKind::Package, "com.example.app");
        remote.serial = "   ".to_owned();
        remote.remote_host = Some("  127.0.0.1:7891 ".to_owned());
        remote.token = Some("  secret  ".to_owned());

        let normalized = normalize(remote).expect("a remote request needs no serial");

        assert_eq!(normalized.serial, "remote:127.0.0.1:7891");
        assert_eq!(normalized.remote_host.as_deref(), Some("127.0.0.1:7891"));
        assert_eq!(normalized.token.as_deref(), Some("secret"));

        assert_eq!(
            flat(build_args(&normalized, &PathBuf::from("/tmp/hook.js"))),
            [
                "-H",
                "127.0.0.1:7891",
                "--token",
                "secret",
                "-f",
                "com.example.app",
                "-l",
                "/tmp/hook.js"
            ]
        );
    }

    #[test]
    fn a_remote_session_keeps_an_explicit_serial_and_omits_the_token_flag() {
        let mut remote = request(InjectMode::Attach, TargetKind::Pid, "4242");
        remote.serial = "R58M1234AB".to_owned();
        remote.remote_host = Some("10.0.0.5:27042".to_owned());

        let normalized = normalize(remote).expect("the request is valid");
        let args = flat(build_args(&normalized, &PathBuf::from("/tmp/hook.js")));

        assert_eq!(normalized.serial, "R58M1234AB");
        assert_eq!(
            args,
            ["-H", "10.0.0.5:27042", "-p", "4242", "-l", "/tmp/hook.js"],
            "a remote session must never also pass -D"
        );
    }

    #[test]
    fn a_malformed_remote_host_is_refused_before_a_process_exists() {
        for host in [
            "127.0.0.1:7891; rm -rf /",
            "127.0.0.1:7891 | sh",
            "host`whoami`",
            "host$(whoami)",
            "a b",
            "127.0.0.1:7891\nmalicious",
        ] {
            let mut remote = request(InjectMode::Attach, TargetKind::Pid, "4242");
            remote.remote_host = Some(host.to_owned());

            let error = normalize(remote).expect_err("the host is not usable");
            assert_eq!(error.code, ErrorCode::DeviceNotFound, "{host}");
            assert!(
                !error.message.contains(host.trim()),
                "the rejected value is never echoed back"
            );
        }
    }

    #[test]
    fn a_token_with_a_line_break_is_refused_instead_of_trimmed() {
        let mut remote = request(InjectMode::Attach, TargetKind::Pid, "4242");
        remote.remote_host = Some("127.0.0.1:7891".to_owned());
        remote.token = Some("secret\nsecond".to_owned());

        let error = normalize(remote).expect_err("a token is one argument");

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    #[test]
    fn a_blank_remote_host_and_token_mean_usb_with_no_token() {
        let mut request = request(InjectMode::Attach, TargetKind::Pid, "4242");
        request.remote_host = Some("   ".to_owned());
        request.token = Some("  ".to_owned());

        let normalized = normalize(request).expect("the request is a USB one");

        assert_eq!(normalized.remote_host, None);
        assert_eq!(normalized.token, None);
        assert_eq!(normalized.serial, "R58M1234AB");
    }

    #[test]
    fn the_bridge_config_names_the_target_and_the_materialised_script() {
        let mut spawn = request(InjectMode::Spawn, TargetKind::Package, " com.example.app ");
        spawn.serial = "R58M1234AB".to_owned();
        spawn.target = "com.example.app".to_owned();

        let config: serde_json::Value = serde_json::from_str(&bridge_config(
            &spawn,
            &PathBuf::from("/tmp/hook-s-1.js"),
            Some("v8"),
        ))
        .expect("the config is JSON");

        assert_eq!(config["serial"], json!("R58M1234AB"));
        assert_eq!(config["mode"], json!("spawn"));
        assert_eq!(config["targetKind"], json!("package"));
        assert_eq!(config["target"], json!("com.example.app"));
        assert_eq!(config["runtime"], json!("v8"));
        assert!(config["scriptPath"]
            .as_str()
            .is_some_and(|path| path.ends_with("hook-s-1.js")));
        assert!(
            config["remoteHost"].is_null() && config["token"].is_null(),
            "a USB session carries neither field, so the bridge stays on -D"
        );

        let without_runtime: serde_json::Value = serde_json::from_str(&bridge_config(
            &spawn,
            &PathBuf::from("/tmp/hook-s-1.js"),
            None,
        ))
        .expect("the config is JSON");
        assert!(without_runtime["runtime"].is_null());
    }

    #[test]
    fn the_bridge_config_carries_the_remote_endpoint_and_its_token() {
        let mut remote = request(InjectMode::Attach, TargetKind::Name, "com.example.app");
        remote.serial = "remote:127.0.0.1:7891".to_owned();
        remote.remote_host = Some("127.0.0.1:7891".to_owned());
        remote.token = Some("secret".to_owned());
        let normalized = normalize(remote).expect("the request is valid");

        let config: serde_json::Value = serde_json::from_str(&bridge_config(
            &normalized,
            &PathBuf::from("/tmp/hook-s-1.js"),
            None,
        ))
        .expect("the config is JSON");

        assert_eq!(config["remoteHost"], json!("127.0.0.1:7891"));
        assert_eq!(config["token"], json!("secret"));
        assert_eq!(config["serial"], json!("remote:127.0.0.1:7891"));
    }

    #[test]
    fn a_gadget_request_defaults_the_endpoint_target_and_serial() {
        let mut gadget = request(InjectMode::Attach, TargetKind::Name, "   ");
        gadget.serial = "  ".to_owned();
        gadget.is_gadget = true;

        let normalized = normalize(gadget).expect("a gadget request needs no adb serial");

        assert!(normalized.is_gadget);
        assert_eq!(
            normalized.remote_host.as_deref(),
            Some(crate::core::storage::DEFAULT_GADGET_HOST)
        );
        assert_eq!(
            normalized.target,
            crate::core::storage::DEFAULT_GADGET_TARGET
        );
        assert_eq!(
            normalized.target_kind,
            TargetKind::Name,
            "`Gadget` is a process name, not a package"
        );
        assert_eq!(
            normalized.serial,
            format!("gadget:{}", crate::core::storage::DEFAULT_GADGET_HOST)
        );

        assert_eq!(
            flat(build_args(&normalized, &PathBuf::from("/tmp/hook.js"))),
            [
                "-H",
                crate::core::storage::DEFAULT_GADGET_HOST,
                "-n",
                crate::core::storage::DEFAULT_GADGET_TARGET,
                "-l",
                "/tmp/hook.js"
            ],
            "a gadget is reached over TCP, never through -D"
        );
    }

    #[test]
    fn a_gadget_keeps_an_explicit_endpoint_target_and_serial() {
        let mut gadget = request(InjectMode::Attach, TargetKind::Pid, "4242");
        gadget.serial = "gadget:10.0.0.9:27042".to_owned();
        gadget.remote_host = Some("10.0.0.9:27042".to_owned());
        gadget.is_gadget = true;

        let normalized = normalize(gadget).expect("the request is valid");

        assert_eq!(normalized.remote_host.as_deref(), Some("10.0.0.9:27042"));
        assert_eq!(normalized.target, "4242");
        assert_eq!(normalized.target_kind, TargetKind::Pid);
        assert_eq!(normalized.serial, "gadget:10.0.0.9:27042");
    }

    #[test]
    fn a_gadget_refuses_spawn_with_the_attach_instead_recovery() {
        let mut spawn = request(InjectMode::Spawn, TargetKind::Package, "com.example.app");
        spawn.is_gadget = true;

        let error = normalize(spawn).expect_err("a gadget cannot spawn");

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(
            error.message.contains("does not support spawn mode"),
            "{}",
            error.message
        );
        let recovery = error.recovery.expect("a recovery action is attached");
        assert_eq!(recovery.kind, RecoveryKind::AttachInstead);
        assert_eq!(
            recovery.target.as_deref(),
            Some(crate::core::storage::DEFAULT_GADGET_TARGET)
        );
    }

    #[test]
    fn a_non_gadget_request_keeps_the_spawn_path() {
        let spawn = normalize(request(
            InjectMode::Spawn,
            TargetKind::Package,
            "com.example.app",
        ))
        .expect("a normal spawn is still allowed");

        assert!(!spawn.is_gadget);
        assert_eq!(spawn.remote_host, None);
    }

    #[test]
    fn the_bridge_config_marks_a_gadget_endpoint() {
        let mut gadget = request(InjectMode::Attach, TargetKind::Name, "Gadget");
        gadget.serial = "gadget:127.0.0.1:27042".to_owned();
        gadget.remote_host = Some(crate::core::storage::DEFAULT_GADGET_HOST.to_owned());
        gadget.is_gadget = true;
        let normalized = normalize(gadget).expect("the request is valid");

        let config: serde_json::Value = serde_json::from_str(&bridge_config(
            &normalized,
            &PathBuf::from("/tmp/hook-s-1.js"),
            None,
        ))
        .expect("the config is JSON");

        assert_eq!(config["isGadget"], json!(true));
        assert_eq!(config["target"], json!("Gadget"));
        assert_eq!(
            config["remoteHost"],
            json!(crate::core::storage::DEFAULT_GADGET_HOST)
        );

        let mut usb = request(InjectMode::Attach, TargetKind::Pid, "4242");
        usb.serial = "R58M1234AB".to_owned();
        let usb = normalize(usb).expect("the request is valid");
        let config: serde_json::Value = serde_json::from_str(&bridge_config(
            &usb,
            &PathBuf::from("/tmp/hook-s-1.js"),
            None,
        ))
        .expect("the config is JSON");
        assert_eq!(config["isGadget"], json!(false));
    }

    #[test]
    fn the_bridge_runner_receives_unbuffered_flag_script_and_config_path() {
        let args = flat(bridge_args(
            Path::new("/tmp/hook-s-1.py"),
            Path::new("/tmp/hook-s-1.json"),
        ));

        assert_eq!(args, ["-u", "/tmp/hook-s-1.py", "/tmp/hook-s-1.json"]);
    }
}
