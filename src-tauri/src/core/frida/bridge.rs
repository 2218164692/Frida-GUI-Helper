//! The structured Python runner: discovery, the protocol frame parser, and the
//! knowledge that decides whether the plain Frida CLI can be replaced.
//!
//! Two problems this module exists for:
//!
//! - **The CLI is a REPL, not an event source.** It draws an ASCII banner, echoes
//!   a prompt, prints Python `repr()` of every `send()` payload, and exits with a
//!   traceback on a Windows cp936 console. Every one of those is unparseable, so
//!   a session started through it can never report a structured payload, a pid,
//!   or an RPC result.
//! - **Windows has no `frida` that is not a Python console script.** The wheel
//!   installs `<venv>\Scripts\frida.exe` beside the interpreter that owns it, so
//!   the interpreter is discoverable — but only if the search follows the
//!   installation's own layout instead of guessing from `PATH`.
//!
//! Discovery is deliberately narrow. It reads a `#!` shebang, the directory the
//! CLI lives in, and the parent of a `Scripts`/`bin` directory. It never asks
//! `PATH`: a stub CLI a test wrote into a temp directory must never pick up the
//! developer's global Python, and a session must never run on an interpreter that
//! has no `frida` module. The one probe that answers the second question
//! (`python -c "import frida"`) is lazy and cached per interpreter path.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::process::Command;

use crate::platform::Platform;

/// The embedded runner. `include_str!` keeps it inside the binary: no payload
/// file to ship, no version skew between the shell and the script.
pub const RUNNER_SOURCE: &str = include_str!("bridge.py");

/// The prefix every structured frame carries on stdout.
pub const EVENT_PREFIX: &str = "__FG_EVENT__:";

/// Bytes of one `send()` payload carried inline as base64.
pub const MAX_DATA_BYTES: usize = 65_536;

/// How many bytes of a candidate file are read while looking for a shebang.
const SHEBANG_PROBE_BYTES: usize = 512;

/// How long `python -c "import frida"` may take before the bridge is refused.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// The name every Python interpreter starts with, before its OS suffix.
const PYTHON_STEM: &str = "python";

/// One structured frame the runner prints.
///
/// Typed rather than a bag of JSON: the engine's job is to decide what a frame
/// *means* for the session, and a `Value` would push that decision to every call
/// site. An unknown or malformed frame is `None`, never an error — a runner that
/// prints something unexpected must not kill the session.
#[derive(Debug, Clone, PartialEq)]
pub enum BridgeEvent {
    /// The script loaded. `pid` is the process the session is attached to.
    Ready {
        /// Target process id, when the runner could resolve one.
        pid: Option<u32>,
        /// User exports the script declares, internal helpers already removed.
        exports: Vec<String>,
    },
    /// The device, attach, spawn, or script load failed.
    AttachError {
        /// The reason, as the runner's own exception described it.
        message: String,
        /// The runner's formatted traceback, for the diagnostics pane.
        detail: Option<String>,
    },
    /// One line `console.log`/`console.error` produced inside the script.
    Log {
        /// `debug`, `info`, `warning`, or `error`.
        level: String,
        /// The line itself.
        text: String,
    },
    /// One `send()` call from the script.
    Send {
        /// The JSON payload, as the script serialised it.
        payload: Value,
        /// Up to [`MAX_DATA_BYTES`] of the binary `data` argument, base64.
        data_base64: Option<String>,
        /// The full length of the `data` argument, before truncation.
        data_bytes: usize,
        /// Whether the binary argument was longer than [`MAX_DATA_BYTES`].
        data_truncated: bool,
    },
    /// One uncaught exception inside the script.
    Error {
        /// Frida's one-line description.
        description: String,
        /// The JS stack, when Frida supplied one.
        stack: Option<String>,
        /// The script file the throw came from.
        file_name: Option<String>,
        /// The line the throw came from.
        line_number: Option<u32>,
    },
    /// The session detached, possibly because the target crashed.
    Detached {
        /// Why Frida detached.
        reason: String,
        /// Crash evidence, when the detach was a crash.
        crash: Option<Value>,
    },
    /// The answer to one `rpc`, `eval`, or `list_exports` command.
    RpcResult {
        /// Correlates the answer with the command that asked for it.
        id: String,
        /// Whether the call succeeded.
        ok: bool,
        /// The returned value, on success.
        result: Option<Value>,
        /// The failure text, on failure.
        error: Option<String>,
    },
}

impl BridgeEvent {
    /// Parses one stdout line, or `None` when it is not a protocol frame.
    ///
    /// The prefix is the whole discriminator: a script that prints a line that
    /// happens to be JSON is still a log line, because it is not prefixed.
    #[must_use]
    pub fn parse(line: &str) -> Option<Self> {
        let payload = line.strip_prefix(EVENT_PREFIX)?;
        let value: Value = serde_json::from_str(payload.trim()).ok()?;

        Self::from_value(&value)
    }

    /// Parses a decoded frame object.
    #[must_use]
    pub fn from_value(value: &Value) -> Option<Self> {
        let object = value.as_object()?;

        match text(object, "type")?.as_str() {
            "ready" => Some(Self::Ready {
                pid: u32_of(object, "pid"),
                exports: strings(object, "exports"),
            }),
            "attach_error" => Some(Self::AttachError {
                message: text(object, "message").unwrap_or_else(|| "attach failed".to_owned()),
                detail: text(object, "detail").filter(|detail| !detail.trim().is_empty()),
            }),
            "log" => Some(Self::Log {
                level: text(object, "level").unwrap_or_else(|| "info".to_owned()),
                text: text(object, "text").unwrap_or_default(),
            }),
            "send" => Some(Self::Send {
                payload: object.get("payload").cloned().unwrap_or(Value::Null),
                data_base64: text(object, "dataBase64"),
                data_bytes: usize_of(object, "dataBytes"),
                data_truncated: object
                    .get("dataTruncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            }),
            "error" => Some(Self::Error {
                description: text(object, "description")
                    .unwrap_or_else(|| "the script reported an error".to_owned()),
                stack: text(object, "stack"),
                file_name: text(object, "fileName"),
                line_number: u32_of(object, "lineNumber"),
            }),
            "detached" => Some(Self::Detached {
                reason: text(object, "reason").unwrap_or_else(|| "detached".to_owned()),
                crash: object
                    .get("crash")
                    .filter(|crash| !crash.is_null())
                    .cloned(),
            }),
            "rpc_result" => Some(Self::RpcResult {
                id: text(object, "id").unwrap_or_default(),
                ok: object.get("ok").and_then(Value::as_bool).unwrap_or(false),
                result: object.get("result").cloned(),
                error: text(object, "error"),
            }),
            _ => None,
        }
    }
}

/// A string field of a frame object, trimmed of surrounding whitespace.
fn text(object: &Map<String, Value>, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(|value| value.trim().to_owned())
}

/// A `u32` field, accepting a JSON number or a decimal string.
fn u32_of(object: &Map<String, Value>, key: &str) -> Option<u32> {
    let value = object.get(key)?;

    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

/// A `usize` field, defaulting to zero.
fn usize_of(object: &Map<String, Value>, key: &str) -> usize {
    object
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|number| usize::try_from(number).ok())
        .unwrap_or_default()
}

/// A list of names, ignoring anything that is not a string.
fn strings(object: &Map<String, Value>, key: &str) -> Vec<String> {
    object
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The Python interpreter that owns `cli_path`, when there is one.
///
/// The search order is the installation's own layout, never `PATH`:
///
/// 1. a `#!` shebang naming a `python*` interpreter (Unix venv, pipx, conda);
/// 2. the parent of a `Scripts` / `bin` / `Library/bin` directory the CLI lives
///    in — `<venv>\Scripts\frida.exe` is owned by `<venv>\python.exe`;
/// 3. the CLI's own directory — `<venv>/bin/frida` and `<venv>/bin/python3`.
///
/// A name that does not start with `python` is never accepted as the shebang
/// interpreter: a shell-script stub or a `#!/bin/sh` console wrapper is not a
/// Python installation, and following it would run every session on the wrong
/// program.
#[must_use]
pub fn find_sibling_python(platform: &dyn Platform, cli_path: &Path) -> Option<PathBuf> {
    if let Some(interpreter) = shebang_python(platform, cli_path) {
        return Some(interpreter);
    }

    let cli_dir = cli_path.parent()?;

    // `<venv>\Scripts\frida.exe` -> `<venv>\python.exe`
    if is_environment_bin_dir(platform, cli_dir) {
        if let Some(prefix) = cli_dir.parent() {
            if let Some(interpreter) = find_python_in(platform, prefix) {
                return Some(interpreter);
            }
        }
    }

    // `<venv>/bin/frida` -> `<venv>/bin/python3`
    find_python_in(platform, cli_dir)
}

/// Whether `directory` is one of the layout directories an interpreter owns.
fn is_environment_bin_dir(platform: &dyn Platform, directory: &Path) -> bool {
    platform
        .environment_bin_dirs()
        .iter()
        .any(|layout| directory.ends_with(layout))
}

/// The first `python3`, then `python`, in `directory`.
fn find_python_in(platform: &dyn Platform, directory: &Path) -> Option<PathBuf> {
    let directories = [directory.to_path_buf()];

    for stem in ["python3", PYTHON_STEM] {
        if let Some(found) = platform.find_in(&directories, stem) {
            return Some(found);
        }
    }

    None
}

/// The interpreter a `#!` line names, when it is a `python*` executable.
fn shebang_python(platform: &dyn Platform, cli_path: &Path) -> Option<PathBuf> {
    let mut buffer = [0_u8; SHEBANG_PROBE_BYTES];
    let mut file = std::fs::File::open(cli_path).ok()?;
    let read = file.read(&mut buffer).ok()?;
    // A binary is not a script; refusing to decode one is the point, because a
    // stray `#!` inside a compiled launcher must never name an interpreter.
    let head = std::str::from_utf8(&buffer[..read]).ok()?;
    let first = head.lines().next()?;
    let command = first.strip_prefix("#!")?.trim();

    let mut parts = command.split_whitespace();
    let program = parts.next()?;
    // `#!/usr/bin/env python3` names the interpreter one word further on.
    let program = if Path::new(program)
        .file_stem()
        .is_some_and(|stem| stem.eq_ignore_ascii_case("env"))
    {
        parts.find(|part| !part.starts_with('-'))?
    } else {
        program
    };

    let path = PathBuf::from(program);
    let stem = path.file_stem()?.to_string_lossy().to_ascii_lowercase();

    if !stem.starts_with(PYTHON_STEM) || !platform.is_executable(&path) {
        return None;
    }

    Some(path)
}

/// The cache of "does this interpreter import `frida`?" answers.
///
/// The probe spawns a process, so it must happen once per interpreter rather
/// than once per session.
#[derive(Debug, Default)]
pub struct PythonProbe {
    answers: Mutex<BTreeMap<PathBuf, bool>>,
}

impl PythonProbe {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `python` can `import frida`, probing at most once.
    pub async fn supports_frida(&self, platform: &Arc<dyn Platform>, python: &Path) -> bool {
        if let Some(answer) = self.cached(python) {
            return answer;
        }

        let answer = probe(python, platform).await;
        self.remember(python, answer);

        answer
    }

    /// The cached answer for `python`, if it was already probed.
    #[must_use]
    pub fn cached(&self, python: &Path) -> Option<bool> {
        lock(&self.answers).get(python).copied()
    }

    /// Records an answer, which is also how a test scripts the probe.
    pub fn remember(&self, python: &Path, answer: bool) {
        lock(&self.answers).insert(python.to_path_buf(), answer);
    }
}

/// Runs `python -c "import frida"` under a deadline.
async fn probe(python: &Path, platform: &Arc<dyn Platform>) -> bool {
    let mut command = Command::from(platform.command(python));
    command
        .arg("-c")
        .arg("import frida")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        // A wedged interpreter must not outlive the deadline that abandoned it.
        .kill_on_drop(true);

    let status = tokio::time::timeout(PROBE_TIMEOUT, command.status()).await;

    matches!(status, Ok(Ok(status)) if status.success())
}

/// The labels a CLI-mode session must not present as user output.
///
/// The REPL prints an ASCII-art banner, a `Commands:` help block, and a prompt
/// before it will accept anything. A terminal drawer that shows them is noise,
/// and a log filter that counts them as script output is wrong, so the engine
/// tags them `meta`.
#[must_use]
pub fn is_cli_banner_line(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }

    // Rows that are the whole line, or a whole line of the help block: an exact
    // match, because a substring test for `____` would swallow a script that
    // prints a divider.
    const EXACT: [&str; 5] = [
        "____",
        "Commands:",
        "Attaching...",
        "Resuming main thread",
        "Thank you for using Frida!",
    ];
    if EXACT.contains(&trimmed) {
        return true;
    }

    // Rows the REPL prefixes: the rest of the logo, the help targets, the device
    // announcement, and the spawn narrative. These fragments contain `/`, `|`,
    // `>`, `->`, or a URL, so an accidental collision is not a realistic risk.
    const PREFIXES: [&str; 13] = [
        "/ _  |",
        "| (_| |",
        "> _  |",
        "/_/ |_|",
        ". . . .",
        "help ->",
        "object? ->",
        "object?? ->",
        "exit/quit ->",
        "More info at https://frida.re",
        "Connected to ",
        // The CLI quotes the target in backticks; requiring one keeps a script
        // that says "Spawning worker threads" out of the banner class.
        "Spawning `",
        "Spawned `",
    ];
    if PREFIXES.iter().any(|prefix| trimmed.starts_with(prefix)) {
        return true;
    }

    // `Frida 16.5.9 - A world-class dynamic instrumentation toolkit`
    if trimmed.starts_with("Frida ") && trimmed.contains("A world-class") {
        return true;
    }

    // The REPL prompt: `[Local::com.example]->` or `[...]->`.
    trimmed.starts_with('[') && trimmed.ends_with("->")
}

/// Whether a CLI line proves the session attached.
#[must_use]
pub fn is_cli_ready_line(line: &str) -> bool {
    let trimmed = line.trim();

    trimmed.starts_with("Connected to ") || (trimmed.starts_with('[') && trimmed.ends_with("->"))
}

/// The attach or spawn failure a CLI line reports, if it reports one.
///
/// The Frida CLI prints these on standard output when the server is reachable
/// but the process is not, and then exits zero — which is why the exit code
/// alone cannot classify an attach.
#[must_use]
pub fn cli_failure_message(line: &str) -> Option<String> {
    const MARKERS: [&str; 4] = [
        "Failed to attach:",
        "Failed to spawn:",
        "Unable to find process",
        "Failed to load the script:",
    ];

    let trimmed = line.trim();
    MARKERS
        .iter()
        .find(|marker| trimmed.contains(*marker))
        .map(|_| trimmed.to_owned())
}

/// Locks a probe cache, recovering from a poisoned guard.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake::FakePlatform;
    use serde_json::json;

    fn platform() -> FakePlatform {
        FakePlatform::new()
    }

    #[test]
    fn a_frame_without_the_prefix_is_not_a_protocol_line() {
        assert!(BridgeEvent::parse("console.log('hi')").is_none());
        assert!(BridgeEvent::parse("__FG_EVENT__:not json").is_none());
        assert!(BridgeEvent::parse(&format!("{EVENT_PREFIX}{{}}")).is_none());
        assert!(BridgeEvent::parse(&format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "unknown", "text": "x"})
        ))
        .is_none());
    }

    #[test]
    fn a_ready_frame_reports_the_pid_and_the_user_exports() {
        let line = format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "ready", "pid": 4242, "exports": ["hook", "unhook", 7]})
        );

        assert_eq!(
            BridgeEvent::parse(&line),
            Some(BridgeEvent::Ready {
                pid: Some(4242),
                exports: vec!["hook".to_owned(), "unhook".to_owned()],
            })
        );
    }

    #[test]
    fn a_ready_frame_accepts_a_numeric_string_pid_and_omits_an_unknown_one() {
        let numeric = format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "ready", "pid": "77", "exports": []})
        );
        let unknown = format!("{EVENT_PREFIX}{}", json!({"type": "ready", "exports": []}));

        assert!(matches!(
            BridgeEvent::parse(&numeric),
            Some(BridgeEvent::Ready { pid: Some(77), .. })
        ));
        assert!(matches!(
            BridgeEvent::parse(&unknown),
            Some(BridgeEvent::Ready { pid: None, .. })
        ));
    }

    #[test]
    fn an_attach_error_frame_carries_the_message_and_the_traceback() {
        let line = format!(
            "{EVENT_PREFIX}{}",
            json!({
                "type": "attach_error",
                "message": "unable to connect to remote frida-server",
                "detail": "Traceback (most recent call last):"
            })
        );

        assert_eq!(
            BridgeEvent::parse(&line),
            Some(BridgeEvent::AttachError {
                message: "unable to connect to remote frida-server".to_owned(),
                detail: Some("Traceback (most recent call last):".to_owned()),
            })
        );
    }

    #[test]
    fn a_log_frame_keeps_chinese_text_verbatim() {
        let line = format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "log", "level": "info", "text": "已注入 com.example.app"})
        );

        let Some(BridgeEvent::Log { level, text }) = BridgeEvent::parse(&line) else {
            panic!("a log frame parses");
        };
        assert_eq!(level, "info");
        assert_eq!(text, "已注入 com.example.app");
    }

    #[test]
    fn a_send_frame_carries_the_structured_payload_and_the_bounded_binary() {
        let line = format!(
            "{EVENT_PREFIX}{}",
            json!({
                "type": "send",
                "payload": {"pid": 99, "nested": [1, 2]},
                "dataBase64": "AAEC",
                "dataBytes": 70000,
                "dataTruncated": true
            })
        );

        assert_eq!(
            BridgeEvent::parse(&line),
            Some(BridgeEvent::Send {
                payload: json!({"pid": 99, "nested": [1, 2]}),
                data_base64: Some("AAEC".to_owned()),
                data_bytes: 70_000,
                data_truncated: true,
            })
        );
    }

    #[test]
    fn a_send_frame_without_binary_data_reports_zero_bytes() {
        let line = format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "send", "payload": "text only"})
        );

        assert_eq!(
            BridgeEvent::parse(&line),
            Some(BridgeEvent::Send {
                payload: json!("text only"),
                data_base64: None,
                data_bytes: 0,
                data_truncated: false,
            })
        );
    }

    #[test]
    fn an_error_frame_keeps_the_source_location() {
        let line = format!(
            "{EVENT_PREFIX}{}",
            json!({
                "type": "error",
                "description": "TypeError: x is undefined",
                "stack": "at hook (hook.js:3)",
                "fileName": "hook.js",
                "lineNumber": 3
            })
        );

        assert_eq!(
            BridgeEvent::parse(&line),
            Some(BridgeEvent::Error {
                description: "TypeError: x is undefined".to_owned(),
                stack: Some("at hook (hook.js:3)".to_owned()),
                file_name: Some("hook.js".to_owned()),
                line_number: Some(3),
            })
        );
    }

    #[test]
    fn a_detached_frame_survives_a_missing_crash_object() {
        let with_crash = format!(
            "{EVENT_PREFIX}{}",
            json!({
                "type": "detached",
                "reason": "crashed",
                "crash": {"summary": "Segmentation fault", "report": "...", "parameters": {}}
            })
        );
        let without_crash = format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "detached", "reason": "application-requested", "crash": null})
        );

        assert_eq!(
            BridgeEvent::parse(&with_crash),
            Some(BridgeEvent::Detached {
                reason: "crashed".to_owned(),
                crash: Some(json!({
                    "summary": "Segmentation fault",
                    "report": "...",
                    "parameters": {}
                })),
            })
        );
        assert_eq!(
            BridgeEvent::parse(&without_crash),
            Some(BridgeEvent::Detached {
                reason: "application-requested".to_owned(),
                crash: None,
            })
        );
    }

    #[test]
    fn an_rpc_result_frame_distinguishes_success_from_failure() {
        let ok = format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "rpc_result", "id": "7", "ok": true, "result": {"a": 1}})
        );
        let failed = format!(
            "{EVENT_PREFIX}{}",
            json!({"type": "rpc_result", "id": "8", "ok": false, "error": "boom"})
        );

        assert_eq!(
            BridgeEvent::parse(&ok),
            Some(BridgeEvent::RpcResult {
                id: "7".to_owned(),
                ok: true,
                result: Some(json!({"a": 1})),
                error: None,
            })
        );
        assert_eq!(
            BridgeEvent::parse(&failed),
            Some(BridgeEvent::RpcResult {
                id: "8".to_owned(),
                ok: false,
                result: None,
                error: Some("boom".to_owned()),
            })
        );
    }

    #[test]
    fn the_banner_lines_the_cli_prints_are_recognised() {
        let banner = [
            "    ____",
            "   / _  |   Frida 16.5.9 - A world-class dynamic instrumentation toolkit",
            "  | (_| |",
            "   > _  |   Commands:",
            "  /_/ |_|       help      -> Displays the help system",
            "  . . . .       object?   -> Display information about 'object'",
            "                exit/quit -> Exit",
            "More info at https://frida.re/docs/home/",
            "Connected to USB device Samsung SM-G991B (Android 13)",
            "Attaching...",
            "Spawning `com.example.app`...",
            "Spawned `com.example.app`. Resuming main thread!",
            "Thank you for using Frida!",
            "[USB::com.example.app]->",
            "[Local::System Session]->",
        ];

        for line in banner {
            assert!(
                is_cli_banner_line(line),
                "{line:?} is CLI chrome, not script output"
            );
        }
    }

    #[test]
    fn ordinary_script_output_is_never_classified_as_banner() {
        let output = [
            "hello from the script",
            "____ my own divider ____",
            "Connected devices: 2",
            "[object Object]",
            "Spawning worker threads",
            "pid=4242",
            "exit/quit does not happen here",
        ];

        for line in output {
            assert!(
                !is_cli_banner_line(line),
                "{line:?} is script output and must stay visible"
            );
        }
        assert!(!is_cli_banner_line(""));
        assert!(!is_cli_banner_line("   "));
    }

    #[test]
    fn only_a_connected_line_or_a_prompt_proves_the_cli_attached() {
        assert!(is_cli_ready_line("Connected to USB device Pixel"));
        assert!(is_cli_ready_line("[USB::com.example.app]->"));
        assert!(!is_cli_ready_line("Attaching..."));
        assert!(!is_cli_ready_line("hello"));

        assert_eq!(
            cli_failure_message("Failed to attach: unable to find process with pid 42"),
            Some("Failed to attach: unable to find process with pid 42".to_owned())
        );
        assert_eq!(
            cli_failure_message("Failed to spawn: unable to find app com.gone"),
            Some("Failed to spawn: unable to find app com.gone".to_owned())
        );
        assert_eq!(
            cli_failure_message("Unable to find process with name goner"),
            Some("Unable to find process with name goner".to_owned())
        );
        assert_eq!(cli_failure_message("all good"), None);
    }

    /// A stub CLI a test wrote must never be paired with the host's Python.
    #[test]
    fn a_stub_cli_in_a_temp_directory_has_no_sibling_interpreter() {
        let platform = platform();
        let cli = platform.write_executable("bin", "frida");

        assert_eq!(find_sibling_python(&platform, &cli), None);
    }

    #[test]
    fn a_console_script_shebang_names_an_interpreter_outside_its_directory() {
        let platform = platform();
        let python = platform.write_executable("venv/bin", "python3");
        // The CLI sits in no interpreter layout directory, so only the shebang
        // can associate it with an interpreter.
        let cli = platform.write_file(
            "opt/tools/frida",
            &format!("#!{}\nimport frida\n", python.display()),
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = std::fs::metadata(&cli).expect("the fixture").permissions();
            permissions.set_mode(0o755);
            std::fs::set_permissions(&cli, permissions).expect("the fixture is executable");
        }

        // The parse is platform-independent; Windows never writes a shebang, but
        // a console script from a shared volume can still carry one.
        assert_eq!(find_sibling_python(&platform, &cli), Some(python));
    }

    #[test]
    fn an_env_shebang_without_an_absolute_interpreter_is_refused() {
        let platform = platform();
        // `#!/usr/bin/env python3` names the interpreter relative to `PATH`,
        // which is exactly the association this search refuses to guess: the
        // pipx and conda layouts this resolvers exists for write an absolute
        // shebang, and that case is covered above.
        let cli = platform.write_file("tools/frida", "#!/usr/bin/env python3\nimport frida\n");

        assert_eq!(find_sibling_python(&platform, &cli), None);
    }

    #[test]
    fn a_scripts_directory_resolves_the_venv_root_interpreter() {
        let platform = platform();

        #[cfg(windows)]
        let python = platform.write_executable("venv", "python");
        #[cfg(unix)]
        let python = platform.write_executable("venv", "python3");

        let cli = platform.write_executable("venv/Scripts", "frida");

        assert_eq!(find_sibling_python(&platform, &cli), Some(python));
    }

    #[test]
    fn a_bin_directory_resolves_the_interpreter_beside_the_cli() {
        let platform = platform();
        let python = platform.write_executable("env/bin", "python3");
        let cli = platform.write_executable("env/bin", "frida");

        assert_eq!(find_sibling_python(&platform, &cli), Some(python));
    }

    #[test]
    fn a_non_python_shebang_is_ignored_even_when_the_program_exists() {
        let platform = platform();
        let cli = platform.write_file("bin/frida", "#!/bin/sh\nexit 0\n");

        assert_eq!(find_sibling_python(&platform, &cli), None);
    }

    #[test]
    fn the_probe_cache_answers_a_known_interpreter_without_spawning() {
        let probe = PythonProbe::new();
        let python = PathBuf::from("/nowhere/python3");

        assert_eq!(probe.cached(&python), None);
        probe.remember(&python, true);
        assert_eq!(probe.cached(&python), Some(true));
    }

    #[tokio::test]
    async fn a_cached_probe_answer_is_reused_instead_of_respawning() {
        let platform: Arc<dyn Platform> = Arc::new(platform());
        let probe = PythonProbe::new();
        let python = PathBuf::from("/nowhere/python3");

        probe.remember(&python, false);
        assert!(!probe.supports_frida(&platform, &python).await);

        probe.remember(&python, true);
        assert!(probe.supports_frida(&platform, &python).await);
    }

    #[tokio::test]
    async fn an_interpreter_that_cannot_import_frida_is_refused() {
        let platform = Arc::new(platform());
        platform.set_probe(
            "python3",
            crate::platform::fake::ProbeResponse::Fail {
                text: "ModuleNotFoundError: No module named 'frida'".to_owned(),
                code: 1,
            },
        );
        let python = platform.write_executable("bin", "python3");
        let seam: Arc<dyn Platform> = Arc::clone(&platform) as Arc<dyn Platform>;

        let probe = PythonProbe::new();

        assert!(!probe.supports_frida(&seam, &python).await);
        assert_eq!(probe.cached(&python), Some(false));
    }

    #[tokio::test]
    async fn an_interpreter_that_imports_frida_is_accepted_and_cached() {
        let platform = Arc::new(platform());
        platform.set_probe(
            "python3",
            crate::platform::fake::ProbeResponse::Ok(String::new()),
        );
        let python = platform.write_executable("bin", "python3");
        let seam: Arc<dyn Platform> = Arc::clone(&platform) as Arc<dyn Platform>;

        let probe = PythonProbe::new();

        assert!(probe.supports_frida(&seam, &python).await);
        assert_eq!(probe.cached(&python), Some(true));
        assert_eq!(
            platform.command_calls().len(),
            1,
            "the probe must spawn exactly once and then answer from the cache"
        );
        assert!(probe.supports_frida(&seam, &python).await);
        assert_eq!(platform.command_calls().len(), 1);
    }

    #[test]
    fn the_embedded_runner_is_a_utf8_stdio_script_with_the_event_prefix() {
        assert!(RUNNER_SOURCE.starts_with("# -*- coding: utf-8 -*-"));
        assert!(RUNNER_SOURCE.contains("reconfigure("));
        assert!(RUNNER_SOURCE.contains("errors=\"replace\""));
        assert!(RUNNER_SOURCE.contains(EVENT_PREFIX));
        assert!(RUNNER_SOURCE.contains("ensure_ascii=False"));
        assert!(RUNNER_SOURCE.contains("__fgEval"));
        assert!(RUNNER_SOURCE.contains("import frida"));
        assert!(RUNNER_SOURCE.contains("import frida"), "stdlib only");
        assert_eq!(MAX_DATA_BYTES, 65_536);
    }
}
