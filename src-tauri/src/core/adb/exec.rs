//! The child-process seam every `adb` invocation crosses.
//!
//! Everything the `adb` module knows about *running* a command lives here, and
//! everything it knows about *interpreting* one lives in the module above. That
//! split is what lets the whole device transport — parsing, retries, the server
//! lifecycle — be tested offline against a scripted executor instead of a phone.
//!
//! Three rules the adapter enforces so no caller has to:
//!
//! - **A deadline, always.** A wedged `adb` (a stuck daemon, a device in a bad
//!   USB state) must not hang a command, so every invocation is raced against
//!   its timeout.
//! - **A whole tree terminated.** Losing that race stops the child *and
//!   everything it started* through [`Platform::terminate_tree`], because a
//!   surviving grandchild inherits the pipes: it would keep the reader blocked
//!   long after the deadline, which is the difference between a 150 ms failure
//!   and a twenty-second one.
//! - **A bounded read.** `pm list packages -f` on a shipping device is tens of
//!   kilobytes; a misbehaving build can print megabytes. Output is capped, the
//!   surplus is drained (so the child never blocks on a full pipe), and an
//!   overrun is reported — naming the cap that was exceeded — instead of being
//!   silently truncated.

use std::future::Future;
use std::io::Read;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::error::{AppError, ErrorCode};
use crate::platform::Platform;

/// Bytes of standard output one invocation may keep before it is a failure.
pub const STDOUT_CAP: usize = 4 * 1024 * 1024;

/// Bytes of standard error one invocation may keep before it is a failure.
pub const STDERR_CAP: usize = 256 * 1024;

/// Size of one pipe read.
const READ_CHUNK: usize = 8 * 1024;

/// How often a running child is polled for exit.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// One host invocation: the resolved executable, its arguments, and its deadline.
///
/// Shared beyond `adb`: `frida-ps` and `frida-ls-devices` are the same kind of
/// short-lived child, so they reuse this spec and the runner below rather than
/// growing a second copy of the deadline, the cap, and the tree termination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Absolute path of the resolved executable.
    pub program: PathBuf,
    /// Arguments, including any `-s <serial>` prefix.
    pub args: Vec<String>,
    /// How long the whole invocation may take.
    pub timeout: Duration,
    /// Extra environment variables for the child, in the order they were added.
    ///
    /// `frida-ps` and `frida-ls-devices` are Python console scripts on Windows,
    /// and a cp936 console turns a Chinese app name into a `UnicodeEncodeError`
    /// inside the child. The caller supplies the encoding rather than the runner
    /// guessing, because the runner also serves `adb`, which is not Python.
    pub env: Vec<(String, String)>,
}

impl CommandSpec {
    /// Builds a spec from an executable, its arguments, and a deadline.
    #[must_use]
    pub fn new(program: impl Into<PathBuf>, args: Vec<String>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args,
            timeout,
            env: Vec::new(),
        }
    }

    /// Adds one environment variable, keeping the order the caller gave.
    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// The invocation as one line, without the local executable path.
    ///
    /// The path is deliberately absent: it is machine-specific, and a log line
    /// that carries it cannot be shared in a bug report. The executable's own
    /// file name takes its place, so the same line reads `adb -s … shell …` or
    /// `frida-ps -U` without a caller having to say which one it is.
    #[must_use]
    pub fn display(&self) -> String {
        let label = self.label();

        if self.args.is_empty() {
            return label;
        }

        format!("{label} {}", self.args.join(" "))
    }

    /// The executable's own name — the file stem, so the OS suffix that
    /// `platform` adds (`adb.exe`) does not reach a log line.
    fn label(&self) -> String {
        self.program.file_stem().map_or_else(
            || "adb".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
    }
}

/// What one invocation produced.
///
/// A non-zero exit is *not* an error here: `pidof` exits non-zero when no process
/// matches, and that is a fact the caller wants, not a failure. Classification
/// belongs to the module that knows what the command means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Decoded standard output.
    pub stdout: String,
    /// Decoded standard error.
    pub stderr: String,
    /// Exit code, or `None` when the child was killed by a signal.
    pub exit_code: Option<i32>,
}

impl CommandOutput {
    /// Builds an output value, for adapters and test fixtures.
    #[must_use]
    pub fn new(stdout: impl Into<String>, stderr: impl Into<String>, exit_code: i32) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: stderr.into(),
            exit_code: Some(exit_code),
        }
    }

    /// Whether the child reported success.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.exit_code.unwrap_or(0) == 0
    }

    /// The text a failure should quote: stderr when it has anything, else stdout.
    #[must_use]
    pub fn failure_text(&self) -> &str {
        let stderr = self.stderr.trim();
        if stderr.is_empty() {
            self.stdout.trim()
        } else {
            stderr
        }
    }
}

/// The future an executor returns. Boxed so the trait stays object-safe.
pub type ExecutorFuture<'a> =
    Pin<Box<dyn Future<Output = Result<CommandOutput, AppError>> + Send + 'a>>;

/// Runs one `adb` invocation.
///
/// The product adapter spawns a real child; the test adapter replays scripted
/// answers. Nothing above this trait knows which one it holds.
pub trait CommandExecutor: Send + Sync {
    /// Runs `spec` to completion, its deadline, or its output cap.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::AdbUnavailable`] when the program cannot be started or the
    /// deadline passes, and [`ErrorCode::Internal`] when the child floods a pipe.
    fn execute(&self, spec: CommandSpec) -> ExecutorFuture<'_>;
}

/// The product adapter: a real child process through the platform seam.
///
/// The child is built by [`Platform::command`] — never by `std::process` or
/// `tokio::process` directly — so the no-console-window flag and the Unix
/// process group are the same ones every other child in this application gets,
/// and [`Platform::terminate_tree`] can stop the whole tree.
pub struct ProcessExecutor {
    platform: Arc<dyn Platform>,
    caps: Caps,
}

impl ProcessExecutor {
    /// Builds an executor that spawns through `platform`.
    #[must_use]
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            platform,
            caps: Caps::default(),
        }
    }

    /// Replaces the output caps.
    ///
    /// A test uses a tiny cap to prove the limit without printing megabytes.
    #[must_use]
    pub fn with_output_caps(mut self, stdout: usize, stderr: usize) -> Self {
        self.caps = Caps { stdout, stderr };
        self
    }
}

impl std::fmt::Debug for ProcessExecutor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProcessExecutor")
            .field("caps", &self.caps)
            .finish_non_exhaustive()
    }
}

impl CommandExecutor for ProcessExecutor {
    fn execute(&self, spec: CommandSpec) -> ExecutorFuture<'_> {
        let platform = Arc::clone(&self.platform);
        let caps = self.caps;

        Box::pin(async move {
            // Running a child is blocking work: it belongs on the blocking pool,
            // not on an async worker that other sessions need.
            tokio::task::spawn_blocking(move || run(platform.as_ref(), &spec, caps))
                .await
                .map_err(|error| {
                    AppError::internal(format!("The adb task did not finish: {error}"))
                })?
        })
    }
}

/// How many bytes of each stream one invocation may keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Caps {
    stdout: usize,
    stderr: usize,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            stdout: STDOUT_CAP,
            stderr: STDERR_CAP,
        }
    }
}

/// Spawns, reads both pipes under a cap, and stops the whole tree on expiry.
fn run(platform: &dyn Platform, spec: &CommandSpec, caps: Caps) -> Result<CommandOutput, AppError> {
    let mut command = platform.command(&spec.program);
    command
        .args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (key, value) in &spec.env {
        command.env(key, value);
    }

    let label = spec.label();

    let mut child = command.spawn().map_err(|error| {
        AppError::new(
            ErrorCode::AdbUnavailable,
            format!("{label} could not be started on this host"),
        )
        .with_detail(format!("{}: {error}", spec.display()))
    })?;

    // The readers drain both pipes into bounded buffers, so a child that writes
    // more than the cap can still exit instead of blocking on a full pipe.
    let stdout = child
        .stdout
        .take()
        .map(|pipe| spawn_reader(pipe, caps.stdout));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| spawn_reader(pipe, caps.stderr));

    let expires_at = Instant::now() + spec.timeout;

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= expires_at {
                    stop(platform, &mut child);
                    // Stopping the tree closes the pipes, so both readers end on
                    // their own; joining them here would risk waiting on a pipe
                    // that nobody is left to close.
                    drop(stdout);
                    drop(stderr);

                    return Err(AppError::new(
                        ErrorCode::AdbUnavailable,
                        format!(
                            "{label} did not answer within {} seconds",
                            spec.timeout.as_secs()
                        ),
                    )
                    .with_detail(spec.display()));
                }

                std::thread::sleep(POLL_INTERVAL);
            }
            Err(error) => {
                stop(platform, &mut child);
                drop(stdout);
                drop(stderr);

                return Err(AppError::new(
                    ErrorCode::AdbUnavailable,
                    format!("{label} could not be waited for"),
                )
                .with_detail(format!("{}: {error}", spec.display())));
            }
        }
    };

    let (stdout, stdout_overran) = collect(stdout);
    let (stderr, stderr_overran) = collect(stderr);

    if stdout_overran {
        return Err(overran(
            &label,
            caps.stdout,
            "standard output",
            "this application reads",
        ));
    }
    if stderr_overran {
        return Err(overran(
            &label,
            caps.stderr,
            "standard error",
            "this application reports",
        ));
    }

    Ok(CommandOutput {
        stdout,
        stderr,
        exit_code: status.code(),
    })
}

/// Stops a child that overran its deadline, tree and all.
fn stop(platform: &dyn Platform, child: &mut Child) {
    let _ = platform.terminate_tree(child);
}

/// The error a capped stream produces, naming the cap it exceeded.
fn overran(program: &str, cap: usize, stream: &str, consequence: &str) -> AppError {
    AppError::new(
        ErrorCode::Internal,
        format!("{program} produced more {stream} than {consequence}"),
    )
    .with_detail(format!("{program} exceeded the {cap} byte cap on {stream}"))
}

/// Reads a pipe into a bounded buffer, draining the surplus so the child runs on.
fn spawn_reader(mut pipe: impl Read + Send + 'static, cap: usize) -> JoinHandle<(String, bool)> {
    std::thread::spawn(move || {
        let mut collected: Vec<u8> = Vec::new();
        let mut overran = false;
        let mut chunk = [0_u8; READ_CHUNK];

        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    let room = cap.saturating_sub(collected.len());
                    if read > room {
                        overran = true;
                    }
                    collected.extend_from_slice(&chunk[..read.min(room)]);
                }
                Err(_) => break,
            }
        }

        (String::from_utf8_lossy(&collected).into_owned(), overran)
    })
}

/// Waits for one reader and reports what it kept.
fn collect(reader: Option<JoinHandle<(String, bool)>>) -> (String, bool) {
    reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake::{FakePlatform, ProbeResponse};

    /// A platform whose `adb` fixture answers with `response`, and its path.
    fn fixture(response: ProbeResponse) -> (Arc<FakePlatform>, PathBuf) {
        let platform = Arc::new(FakePlatform::new());
        platform.set_probe("adb", response);
        let program = platform.write_executable("bin", "adb");

        (platform, program)
    }

    /// The fixture platform as the seam the executor takes.
    fn seam(platform: &Arc<FakePlatform>) -> Arc<dyn Platform> {
        Arc::clone(platform) as Arc<dyn Platform>
    }

    #[test]
    fn an_environment_variable_is_carried_by_the_spec_and_never_rendered() {
        let spec = CommandSpec::new(
            "/tools/frida-ps",
            vec!["-D".to_owned()],
            Duration::from_secs(5),
        )
        .with_env("PYTHONIOENCODING", "utf-8")
        .with_env("PYTHONUTF8", "1");

        assert_eq!(
            spec.env,
            [
                ("PYTHONIOENCODING".to_owned(), "utf-8".to_owned()),
                ("PYTHONUTF8".to_owned(), "1".to_owned())
            ],
            "the order the caller gave is the order the child receives"
        );
        assert_eq!(spec.display(), "frida-ps -D");
        assert!(
            !spec.display().contains("PYTHONIOENCODING"),
            "a secret-bearing environment value must never reach a log line"
        );
    }

    #[tokio::test]
    async fn a_child_receives_the_environment_the_spec_asked_for() {
        let platform = Arc::new(FakePlatform::new());
        // The fixture echoes one of its own variables, so the assertion is about
        // what the child saw rather than about what the spec recorded.
        #[cfg(windows)]
        let body = "@echo off\r\necho %PYTHONIOENCODING%\r\nexit /b 0\r\n";
        #[cfg(unix)]
        let body = "#!/bin/sh\necho \"$PYTHONIOENCODING\"\nexit 0\n";
        let program = platform.set_command_script("frida-ps", body);
        let executor = ProcessExecutor::new(seam(&platform));

        let output = executor
            .execute(
                CommandSpec::new(program, Vec::new(), Duration::from_secs(10))
                    .with_env("PYTHONIOENCODING", "utf-8"),
            )
            .await
            .expect("the fixture answers");

        assert_eq!(
            output.stdout.trim(),
            "utf-8",
            "the child must inherit the variable the spec named"
        );
    }

    #[test]
    fn a_spec_renders_without_the_local_executable_path() {
        let spec = CommandSpec::new(
            "/home/someone/platform-tools/adb",
            vec!["-s".to_owned(), "R58M".to_owned(), "shell".to_owned()],
            Duration::from_secs(30),
        );

        assert_eq!(spec.display(), "adb -s R58M shell");
        assert!(!spec.display().contains("platform-tools"));
    }

    #[test]
    fn failure_text_prefers_stderr_and_falls_back_to_stdout() {
        assert_eq!(
            CommandOutput::new("", "error: device offline", 1).failure_text(),
            "error: device offline"
        );
        assert_eq!(
            CommandOutput::new("no pids", "", 1).failure_text(),
            "no pids"
        );
        assert!(CommandOutput::new("", "", 0).is_success());
    }

    #[tokio::test]
    async fn a_wedged_child_is_terminated_with_its_whole_tree_at_the_deadline() {
        let (platform, program) = fixture(ProbeResponse::Hang);
        let executor = ProcessExecutor::new(seam(&platform));

        let started = Instant::now();
        let error = executor
            .execute(CommandSpec::new(
                program,
                Vec::new(),
                Duration::from_millis(150),
            ))
            .await
            .expect_err("the fixture outlives its deadline");

        assert_eq!(error.code, ErrorCode::AdbUnavailable);
        assert!(
            error.message.contains("did not answer"),
            "{}",
            error.message
        );
        assert_eq!(
            platform.terminated_pids().len(),
            1,
            "the deadline must go through Platform::terminate_tree"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "a deadline must not wait for the child it abandoned; took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_normal_child_reports_its_output_and_exit_code() {
        let (platform, program) = fixture(ProbeResponse::Ok("hooked".to_owned()));
        let executor = ProcessExecutor::new(seam(&platform));

        let output = executor
            .execute(CommandSpec::new(
                program,
                Vec::new(),
                Duration::from_secs(10),
            ))
            .await
            .expect("the fixture answers");

        assert_eq!(output.stdout.trim(), "hooked");
        assert_eq!(output.exit_code, Some(0));
        assert!(output.is_success());
        assert!(platform.terminated_pids().is_empty());
    }

    #[tokio::test]
    async fn a_non_zero_exit_is_reported_rather_than_raised() {
        let (platform, program) = fixture(ProbeResponse::Fail {
            text: "error: device offline".to_owned(),
            code: 1,
        });
        let executor = ProcessExecutor::new(seam(&platform));

        let output = executor
            .execute(CommandSpec::new(
                program,
                Vec::new(),
                Duration::from_secs(10),
            ))
            .await
            .expect("a non-zero exit is data, not an error");

        assert_eq!(output.exit_code, Some(1));
        assert!(!output.is_success());
        assert!(output.failure_text().contains("offline"));
    }

    #[tokio::test]
    async fn output_over_the_cap_is_rejected_and_names_the_cap_it_exceeded() {
        let (platform, program) = fixture(ProbeResponse::Ok("hooked".to_owned()));
        let executor = ProcessExecutor::new(seam(&platform)).with_output_caps(3, STDERR_CAP);

        let started = Instant::now();
        let error = executor
            .execute(CommandSpec::new(
                program,
                Vec::new(),
                Duration::from_secs(10),
            ))
            .await
            .expect_err("the fixture prints more than three bytes");

        assert_eq!(error.code, ErrorCode::Internal);
        let detail = error.detail.unwrap_or_default();
        assert!(
            detail.contains("3 byte cap on standard output"),
            "the detail must name the cap: {detail}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "an overrun is reported without waiting for the deadline; took {:?}",
            started.elapsed()
        );
    }
}
