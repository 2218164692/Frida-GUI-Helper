//! `adb` device transport (docs/ARCHITECTURE.md §4.3).
//!
//! One module owns everything between "a phone is plugged in" and "a script can
//! be injected": device discovery, installed apps, running processes, shell
//! probes, push, port forwarding, and the complete `frida-server` lifecycle.
//!
//! The interface is deliberately small and the invariants are absolute:
//!
//! - **A serial is always explicit.** No call may fall back to "the only
//!   attached device": the wrong phone is a bug report, not a convenience. An
//!   empty serial is [`ErrorCode::DeviceNotFound`] before `adb` is even resolved.
//! - **A remote path is an allowlist.** `;`, `|`, `$`, quotes, spaces, and globs
//!   are rejected, so a device path can never become a device command.
//! - **A version is compared exactly.** `17.16.4` matches `17.16.4`; it does not
//!   match `17.16.40`, and an unreadable version never counts as a match.
//! - **Every failure is typed.** `adb`'s stderr is classified into the codes the
//!   frontend switches on, never leaked as free text in `message`.
//!
//! Running a command crosses the [`CommandExecutor`] seam, so parsing, retries,
//! and the server lifecycle are all tested offline: the tests replay scripted
//! answers instead of needing a rooted phone on the desk.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::core::toolchain::{Tool, Toolchain};
use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};
use crate::events::{AppLog, EventPayload, EventSink, LogLevel};

pub use exec::{CommandExecutor, CommandOutput, CommandSpec, ProcessExecutor};

mod exec;
mod parse;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;

/// Remote directory that holds the pushed server binary by default.
pub const DEFAULT_SERVER_PATH: &str = "/data/local/tmp/frida-server";

/// Remote file the launched server writes its output to.
pub const SERVER_LOG_PATH: &str = "/data/local/tmp/frida-server.log";

/// Lines of [`SERVER_LOG_PATH`] one read may ask for.
///
/// A tail is read for the moment something went wrong; the last two hundred
/// lines carry that, and a larger request would only push the session history out
/// of the log ring.
pub const MAX_TAIL_LINES: usize = 200;

/// `logcat` entries one read may ask for.
pub const MAX_LOGCAT_ENTRIES: usize = 400;

/// File name the server binary must have on the device.
///
/// The launcher searches for exactly this name (and its `frida-server-*`
/// variants), so a differently named push target would install a binary that
/// nothing can find again.
const FRIDA_SERVER_NAME: &str = "frida-server";

/// Log source for transport chatter.
const SOURCE: &str = "adb";

/// Log source for server-lifecycle chatter.
const SERVER_SOURCE: &str = "frida-server";

/// `adb` failures that usually clear up when the same command is repeated.
///
/// The daemon is restarted by a carrier-specific Android build or a USB
/// re-enumeration now and then; one silent retry turns a puzzling red badge into
/// no visible event at all. A wrong ABI, an unaccepted host key, and an offline
/// device are *not* transient and are never retried.
const TRANSIENT_MARKERS: [&str; 6] = [
    "error: closed",
    "protocol fault",
    "connection reset",
    "cannot connect to daemon",
    "daemon not running",
    "connection refused",
];

/// One transport reported by `adb devices -l`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    /// Stable identifier used by every other call: a USB serial or `host:port`.
    pub serial: String,
    /// State verbatim: `device`, `unauthorized`, `offline`, `recovery`, …
    pub state: String,
    /// `model:` attribute, when the device reports one.
    pub model: Option<String>,
    /// `product:` attribute.
    pub product: Option<String>,
    /// `transport_id:` attribute, used to disambiguate two identical serials.
    pub transport_id: Option<String>,
    /// Whether this transport is in the one state that allows commands.
    pub is_authorized: bool,
}

impl Device {
    /// The most human label the device offered, for a picker row.
    #[must_use]
    pub fn label(&self) -> &str {
        self.model
            .as_deref()
            .or(self.product.as_deref())
            .unwrap_or("Android device")
    }
}

/// One application installed on the device.
///
/// Named `AppEntry`, not `AppInfo`: `commands::health::AppInfo` describes this
/// application and its build, and two DTOs called `AppInfo` in one crate is the
/// kind of collision that survives review and breaks the wire contract later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppEntry {
    /// Package name, e.g. `com.example.app`.
    pub package: String,
    /// APK path on the device, when `pm` reported one.
    pub path: Option<String>,
    /// Display name; the package name until a label source is added.
    pub name: String,
    /// Whether the APK ships with the system image.
    pub system: bool,
}

/// One process running on the device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    /// Process id.
    pub pid: u32,
    /// Owning user (`u0_a123`), when the header had a user column.
    pub user: Option<String>,
    /// Process name; may carry arguments, a path, or a `package:service` suffix.
    pub name: String,
    /// Package extracted from the name, when it names one.
    pub package: Option<String>,
}

/// The result of one `adb shell` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOutput {
    /// Whatever the command wrote on standard output.
    pub stdout: String,
    /// Exit code, or `None` when the child was killed by a signal.
    pub exit_code: Option<i32>,
}

impl ShellOutput {
    /// The output without surrounding whitespace.
    #[must_use]
    pub fn trimmed(&self) -> &str {
        self.stdout.trim()
    }

    /// Whether the command printed anything but whitespace.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trimmed().is_empty()
    }
}

/// What the shell on the device turned out to be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RootProbe {
    /// Whether one of the `su` strategies produced a `uid=0` identity.
    pub rooted: bool,
    /// The identity line the device printed, so a failure is explainable.
    pub identity: String,
}

/// Lifecycle state of `frida-server` on the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerState {
    /// Running, and its version matches the desktop CLI.
    Running,
    /// No process found.
    Stopped,
    /// Running, but its version differs from the desktop CLI.
    Mismatch,
    /// Running, but its version could not be read.
    Degraded,
    /// The device could not be reached at all.
    Unavailable,
}

/// What the device reported about its `frida-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerStatus {
    /// Lifecycle state.
    pub state: ServerState,
    /// Pid list, space separated, when something is running.
    pub pid: Option<String>,
    /// Remote path of the binary that was inspected.
    pub path: Option<String>,
    /// Version the device binary reported.
    pub server_version: Option<String>,
    /// Version the resolved desktop CLI reported.
    pub cli_version: Option<String>,
    /// Whether the two versions are exactly equal.
    pub version_match: bool,
    /// Why the state is not [`ServerState::Running`].
    pub error: Option<String>,
}

impl ServerStatus {
    /// Whether the server is running the version the CLI expects.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.state == ServerState::Running && self.version_match
    }
}

/// What a start should install, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerStartRequest {
    /// Device to start the server on.
    pub serial: String,
    /// Local artifact to push; `None` uses a binary already on the device.
    pub local_path: Option<PathBuf>,
    /// Remote path; `None` uses [`DEFAULT_SERVER_PATH`].
    pub remote_path: Option<String>,
    /// Stop a running server even when the version already matches.
    pub force_restart: bool,
    /// Version the device binary must report; `None` uses the resolved CLI.
    pub expected_version: Option<String>,
}

impl ServerStartRequest {
    /// A request to start (or reuse) the server on `serial`.
    #[must_use]
    pub fn new(serial: impl Into<String>) -> Self {
        Self {
            serial: serial.into(),
            local_path: None,
            remote_path: None,
            force_restart: false,
            expected_version: None,
        }
    }

    /// Pushes `path` to the device before starting it.
    #[must_use]
    pub fn with_local_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.local_path = Some(path.into());
        self
    }

    /// Starts the server from `path` on the device.
    #[must_use]
    pub fn with_remote_path(mut self, path: impl Into<String>) -> Self {
        self.remote_path = Some(path.into());
        self
    }

    /// Restarts a server that is already running.
    #[must_use]
    pub fn with_force_restart(mut self) -> Self {
        self.force_restart = true;
        self
    }

    /// Requires the device binary to report `version`.
    #[must_use]
    pub fn with_expected_version(mut self, version: impl Into<String>) -> Self {
        self.expected_version = Some(version.into());
        self
    }
}

/// The outcome of a stop request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerStop {
    /// Whether a process was running before the stop.
    pub was_running: bool,
    /// One line describing what happened, safe to log.
    pub detail: String,
}

/// Deadlines and settle delays the transport uses.
///
/// They are fields rather than constants so a test can run the full lifecycle
/// instantly: a poll loop that really sleeps would add seconds per case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timing {
    /// Deadline for one `adb` invocation.
    pub command_timeout: Duration,
    /// Pause before a transient failure is retried.
    pub retry_delay: Duration,
    /// Total invocations per command, retries included.
    pub attempts: u32,
    /// Pause between two lifecycle polls.
    pub poll_interval: Duration,
    /// How many times a start waits for a pid to appear.
    pub start_polls: u32,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            command_timeout: Duration::from_secs(30),
            retry_delay: Duration::from_millis(150),
            attempts: 2,
            poll_interval: Duration::from_millis(250),
            start_polls: 6,
        }
    }
}

impl Timing {
    /// The default deadlines with every pause removed, for tests and probes.
    #[must_use]
    pub fn instant() -> Self {
        Self {
            retry_delay: Duration::ZERO,
            poll_interval: Duration::ZERO,
            ..Self::default()
        }
    }
}

/// The device transport.
pub struct Adb {
    toolchain: Arc<Toolchain>,
    sink: Arc<dyn EventSink>,
    executor: Arc<dyn CommandExecutor>,
    timing: Timing,
}

impl Adb {
    /// Builds a transport that spawns real `adb` children through the platform
    /// seam of the toolchain it was given.
    #[must_use]
    pub fn production(toolchain: Arc<Toolchain>, sink: Arc<dyn EventSink>) -> Self {
        let executor: Arc<dyn CommandExecutor> =
            Arc::new(ProcessExecutor::new(Arc::clone(toolchain.platform())));

        Self {
            toolchain,
            sink,
            executor,
            timing: Timing::default(),
        }
    }

    /// Replaces the process seam, so a test replays scripted answers.
    #[must_use]
    pub fn with_executor(mut self, executor: Arc<dyn CommandExecutor>) -> Self {
        self.executor = executor;
        self
    }

    /// Replaces the deadlines and settle delays.
    #[must_use]
    pub fn with_timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// The toolchain this transport resolves `adb` and `frida` through.
    #[must_use]
    pub fn toolchain(&self) -> &Arc<Toolchain> {
        &self.toolchain
    }

    /// The child-process seam, so one bounded runner serves every host CLI.
    ///
    /// `frida-ls-devices` and `frida-ps` are ordinary short-lived children with
    /// the same deadline, output cap, and tree termination as `adb`. Sharing the
    /// executor keeps that one implementation of "spawn, cap, kill the tree" and
    /// lets a test script every host CLI through one fake.
    #[must_use]
    pub fn executor(&self) -> Arc<dyn CommandExecutor> {
        Arc::clone(&self.executor)
    }

    /// Lists the attached transports, sorted by serial.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::AdbUnavailable`] when `adb` cannot be resolved or its server
    /// is not answering.
    pub async fn devices(&self) -> Result<Vec<Device>, AppError> {
        let output = self
            .invoke(None, vec!["devices".to_owned(), "-l".to_owned()], true)
            .await?;
        let devices = parse::parse_devices(&output.stdout);

        self.log(
            LogLevel::Info,
            SOURCE,
            format!("{} device(s) attached", devices.len()),
        );

        Ok(devices)
    }

    /// Lists installed applications, sorted by package.
    ///
    /// `include_system` adds system packages; without it `pm list packages -3`
    /// only reports third-party installs, which is what a target picker wants.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn apps(
        &self,
        serial: &str,
        include_system: bool,
    ) -> Result<Vec<AppEntry>, AppError> {
        let mut argv = vec![
            "pm".to_owned(),
            "list".to_owned(),
            "packages".to_owned(),
            "-f".to_owned(),
        ];
        if !include_system {
            argv.push("-3".to_owned());
        }

        let output = self.shell_argv(serial, argv, true).await?;
        let apps = parse::parse_packages(&output.stdout);

        self.log(
            LogLevel::Info,
            SOURCE,
            format!("{} app(s) found", apps.len()),
        );

        Ok(apps)
    }

    /// Lists running processes, sorted by name then pid.
    ///
    /// `ps -A` is the modern form; a build without it falls back to `ps`. The
    /// first failure is the one reported when both fail, because it names the
    /// better command.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn processes(&self, serial: &str) -> Result<Vec<ProcessInfo>, AppError> {
        let output = match self
            .shell_argv(serial, vec!["ps".to_owned(), "-A".to_owned()], true)
            .await
        {
            Ok(output) => output,
            Err(primary) => {
                self.log(
                    LogLevel::Warn,
                    SOURCE,
                    "ps -A is unavailable on this device, falling back to ps",
                );
                match self.shell_argv(serial, vec!["ps".to_owned()], true).await {
                    Ok(output) => output,
                    Err(_) => return Err(primary),
                }
            }
        };

        let processes = parse::parse_processes(&output.stdout);

        self.log(
            LogLevel::Info,
            SOURCE,
            format!("{} process(es) found", processes.len()),
        );

        Ok(processes)
    }

    /// Runs one command on the device with each argument passed as its own
    /// argument, so nothing the caller supplies is re-parsed by the device shell.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn shell(&self, serial: &str, argv: &[&str]) -> Result<ShellOutput, AppError> {
        let argv: Vec<String> = argv.iter().map(|argument| (*argument).to_owned()).collect();

        self.shell_argv(serial, argv, true).await
    }

    /// Runs one whole command line on the device.
    ///
    /// Only for commands this module composes itself (a pipeline, an `if`
    /// chain): a caller with user input must use [`Adb::shell`].
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn shell_command(
        &self,
        serial: &str,
        command: &str,
    ) -> Result<ShellOutput, AppError> {
        self.shell_command_quiet(serial, command).await
    }

    /// Pushes one local file to the device, returning the path it landed on.
    ///
    /// When `remote` already names a directory, the file's own name is appended
    /// — `adb push` would otherwise decide the same thing but say nothing about
    /// it, and the caller needs the resolved path to verify the binary.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ServerPushFailed`] when the local file is unreadable or the
    /// transfer fails, [`ErrorCode::DeviceNotFound`] for an empty serial, and
    /// the pass-through classification for a broken transport.
    pub async fn push(&self, serial: &str, local: &Path, remote: &str) -> Result<String, AppError> {
        // The serial is validated before anything local is inspected: a caller
        // with no device must be told that, not that its file name is odd.
        let serial = require_serial(serial)?;

        let Some(name) = local.file_name() else {
            return Err(AppError::new(
                ErrorCode::ServerPushFailed,
                "The local file has no usable file name",
            ));
        };
        let name = name.to_string_lossy().into_owned();

        self.push_as(serial, local, remote, &name).await
    }

    /// Forwards a host port to a device port, so `frida` can reach the server.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn forward(&self, serial: &str, local: u16, remote: u16) -> Result<(), AppError> {
        let serial = require_serial(serial)?;

        self.invoke(
            Some(serial),
            vec![
                "forward".to_owned(),
                format!("tcp:{local}"),
                format!("tcp:{remote}"),
            ],
            true,
        )
        .await?;

        self.log(
            LogLevel::Info,
            SOURCE,
            format!("forwarded tcp:{local} to tcp:{remote}"),
        );

        Ok(())
    }

    /// Probes whether the device gives this host a root shell.
    ///
    /// Three strategies, in the order that works on the most devices: `su -c
    /// 'id'`, `su 0 id`, then the plain shell identity so a failure can say what
    /// it actually was. A device that answers with a non-root identity is not an
    /// error here: it is a fact the pre-flight report turns into an action.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure when the shell cannot be reached at all.
    pub async fn probe_root(&self, serial: &str) -> Result<RootProbe, AppError> {
        let serial = require_serial(serial)?;

        for command in ["su -c 'id'", "su 0 id"] {
            let Ok(output) = self.shell_command_quiet(serial, command).await else {
                continue;
            };

            let identity = output.trimmed().to_owned();
            if identity.contains("uid=0") {
                return Ok(RootProbe {
                    rooted: true,
                    identity,
                });
            }
        }

        let identity = self
            .shell_command_quiet(serial, "id")
            .await?
            .trimmed()
            .to_owned();

        Ok(RootProbe {
            rooted: false,
            identity,
        })
    }

    /// Reads the device's primary ABI.
    ///
    /// `ro.product.cpu.abilist` is comma separated (`arm64-v8a,armeabi-v7a,…`)
    /// and its first entry is the ABI the device actually runs, which is the one
    /// a server artifact is published for. `ro.product.cpu.abi` is the fallback
    /// for builds that do not define the list.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and
    /// [`ErrorCode::Internal`] when neither property is readable.
    pub async fn probe_abi(&self, serial: &str) -> Result<String, AppError> {
        let serial = require_serial(serial)?;

        for property in ["ro.product.cpu.abilist", "ro.product.cpu.abi"] {
            let Ok(value) = self.getprop(serial, property).await else {
                continue;
            };

            let primary = value.split(',').next().unwrap_or_default().trim();
            if !primary.is_empty() {
                return Ok(primary.to_owned());
            }
        }

        Err(AppError::new(
            ErrorCode::Internal,
            format!("The ABI of {serial} could not be read"),
        )
        .with_detail("tried ro.product.cpu.abilist and ro.product.cpu.abi"))
    }

    /// Reads one system property.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn getprop(&self, serial: &str, key: &str) -> Result<String, AppError> {
        let output = self
            .shell_argv(serial, vec!["getprop".to_owned(), key.to_owned()], false)
            .await?;

        Ok(output.trimmed().to_owned())
    }

    /// Reads the SELinux enforcement mode (`enforcing`, `permissive`, `disabled`).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn selinux_mode(&self, serial: &str) -> Result<String, AppError> {
        let output = self
            .shell_argv(serial, vec!["getenforce".to_owned()], false)
            .await?;
        let mode = output.trimmed().to_ascii_lowercase();

        Ok(mode)
    }

    /// Whether `package` is installed on the device.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn package_installed(&self, serial: &str, package: &str) -> Result<bool, AppError> {
        let output = self
            .shell_argv(
                serial,
                vec!["pm".to_owned(), "path".to_owned(), package.to_owned()],
                false,
            )
            .await?;

        Ok(output.stdout.contains("package:"))
    }

    /// Reads the server's state, pid, path, and version without changing anything
    /// on the device.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn server_status(
        &self,
        serial: &str,
        remote_path: Option<&str>,
    ) -> Result<ServerStatus, AppError> {
        let serial = require_serial(serial)?;
        let cli_version = self.cli_version();

        let mut status = ServerStatus {
            state: ServerState::Stopped,
            pid: None,
            path: None,
            server_version: None,
            cli_version: cli_version.clone(),
            version_match: false,
            error: Some("frida-server is not running on the device".to_owned()),
        };

        let pids = match self.server_pids(serial).await {
            Ok(pids) => pids,
            Err(error) => {
                status.state = ServerState::Unavailable;
                status.error = Some(error.message);
                return Ok(status);
            }
        };

        if pids.is_empty() {
            return Ok(status);
        }

        status.state = ServerState::Running;
        status.pid = Some(pids.join(" "));

        let inspected = self.inspect_server(serial, remote_path).await;
        status.path = inspected.path.clone();

        match inspected.version {
            None => {
                status.state = ServerState::Degraded;
                status.error =
                    Some("frida-server is running but its version could not be read".to_owned());
            }
            Some(version) => {
                status.server_version = Some(version.clone());
                match cli_version {
                    Some(cli) if versions_match(&cli, &version) => {
                        status.version_match = true;
                        status.error = None;
                    }
                    Some(cli) => {
                        status.state = ServerState::Mismatch;
                        status.error = Some(format!(
                            "The desktop CLI is {cli} but the device server is {version}"
                        ));
                    }
                    // Without a CLI version there is nothing to compare against;
                    // the pre-flight CLI check reports that separately.
                    None => status.error = None,
                }
            }
        }

        Ok(status)
    }

    /// Pushes (when needed), verifies, and launches the server.
    ///
    /// The order is the point. A server that is already running is left alone
    /// when it reports the expected version and no restart was forced; otherwise
    /// it is stopped first, because a file at the target path does not prove
    /// which executable the existing process loaded. The binary is then pushed
    /// (or discovered on the device) and made executable, `--version` is checked
    /// against the expected version *exactly*, and only then is the launcher
    /// tried — `su -c`, `su 0 sh -c`, plain `sh -c` — with its output going to
    /// [`SERVER_LOG_PATH`]. A pid is polled for last, so a launch that silently
    /// failed is reported as such instead of as success.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ServerPushFailed`] when the artifact cannot be installed,
    /// [`ErrorCode::ServerVersionMismatch`] when the device binary is a different
    /// version, [`ErrorCode::ServerNotRunning`] when no pid appears, and the
    /// classified transport failure otherwise.
    pub async fn server_start(
        &self,
        request: ServerStartRequest,
    ) -> Result<ServerStatus, AppError> {
        let serial = require_serial(&request.serial)?.to_owned();
        let remote = parse::normalize_remote_path(request.remote_path.as_deref())?;
        let expected = match request.expected_version.as_deref() {
            Some(version) if !version.trim().is_empty() => parse::normalize_version(version),
            _ => self.cli_version().unwrap_or_default(),
        };

        if let Some(pids) = self.server_pid(&serial).await? {
            if !request.force_restart {
                // A running process is only trustworthy once its own version has
                // been read: "something called frida-server is running" is not
                // the same claim as "the device runs the CLI version".
                let running = self.server_status(&serial, Some(&remote)).await?;

                // The caller's expectation decides, not the CLI: a caller may
                // pin a version the desktop CLI does not match (an older device
                // image, a probe run). `is_ready()` would answer the wrong
                // question and restart a server the caller asked for.
                let already_expected = running
                    .server_version
                    .as_deref()
                    .is_some_and(|server| versions_match(server, &expected));

                if already_expected || expected.is_empty() {
                    self.log(
                        LogLevel::Info,
                        SERVER_SOURCE,
                        format!("frida-server is already running ({pids})"),
                    );
                    return Ok(running);
                }
            }

            self.log(
                LogLevel::Info,
                SERVER_SOURCE,
                format!("stopping frida-server ({pids}) before installing {expected}"),
            );
            self.server_stop(&serial).await?;
            tokio::time::sleep(self.timing.poll_interval).await;
        }

        let installed = match request.local_path.as_deref() {
            Some(local) => {
                self.push_as(&serial, local, &remote, FRIDA_SERVER_NAME)
                    .await?
            }
            None => self.find_server_binary(&serial, Some(&remote)).await?,
        };

        self.ensure_executable(&serial, &installed).await?;
        let version = self.verify_server_binary(&serial, &installed).await?;
        parse::require_version(&version, &expected, &installed)?;

        self.log(
            LogLevel::Info,
            SERVER_SOURCE,
            format!("device binary verified: {installed} ({version})"),
        );

        self.launch_server(&serial, &installed).await?;

        let mut pid = None;
        for _ in 0..self.timing.start_polls {
            tokio::time::sleep(self.timing.poll_interval).await;
            if let Some(found) = self.server_pid(&serial).await? {
                pid = Some(found);
                break;
            }
        }

        let Some(pid) = pid else {
            return Err(AppError::new(
                ErrorCode::ServerNotRunning,
                format!("frida-server did not start on {serial}"),
            )
            .with_detail(format!(
                "launched {installed} but no process appeared; check root access, SELinux, and the binary architecture"
            )));
        };

        self.log(
            LogLevel::Info,
            SERVER_SOURCE,
            format!("frida-server started: {pid}"),
        );

        // `installed` is the path that was just made executable and verified;
        // `remote` may be the directory the push resolved away from.
        self.server_status(&serial, Some(&installed)).await
    }

    /// Stops every `frida-server` process on the device.
    ///
    /// Six strategies are tried — `kill -9` through `su` and directly, then
    /// `pkill -9 -f` the same three ways — and after each one the pids are read
    /// again: a `kill` that lost the race is not a stop.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and
    /// [`ErrorCode::Internal`] when a pid survives every strategy.
    pub async fn server_stop(&self, serial: &str) -> Result<ServerStop, AppError> {
        let serial = require_serial(serial)?;
        let pids = self.server_pids(serial).await?;

        if pids.is_empty() {
            return Ok(ServerStop {
                was_running: false,
                detail: "frida-server was not running".to_owned(),
            });
        }

        let pid_list = pids.join(" ");
        let kill = format!("kill -9 {pid_list}");
        let pkill = "pkill -9 -f frida-server".to_owned();

        for command in [
            format!("su -c {}", parse::shell_quote(&kill)),
            format!("su 0 sh -c {}", parse::shell_quote(&kill)),
            kill,
            format!("su -c {}", parse::shell_quote(&pkill)),
            format!("su 0 sh -c {}", parse::shell_quote(&pkill)),
            pkill,
        ] {
            if let Err(error) = self.shell_command_quiet(serial, &command).await {
                self.log(
                    LogLevel::Warn,
                    SERVER_SOURCE,
                    format!("stop strategy failed: {}", error.message),
                );
            }

            tokio::time::sleep(self.timing.poll_interval).await;

            if self.server_pids(serial).await?.is_empty() {
                self.log(
                    LogLevel::Info,
                    SERVER_SOURCE,
                    format!("frida-server stopped ({pid_list})"),
                );

                return Ok(ServerStop {
                    was_running: true,
                    detail: format!("stopped frida-server ({pid_list})"),
                });
            }
        }

        Err(AppError::new(
            ErrorCode::Internal,
            format!("frida-server ({pid_list}) is still running on {serial}"),
        )
        .with_detail("tried kill -9 and pkill -9 through su -c, su 0 sh -c, and the shell"))
    }

    /// The pids of every `frida-server` process, space separated.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn server_pid(&self, serial: &str) -> Result<Option<String>, AppError> {
        let pids = self.server_pids(serial).await?;

        Ok((!pids.is_empty()).then(|| pids.join(" ")))
    }

    /// Reads the last `lines` lines of the log file the launcher writes.
    ///
    /// The count is clamped to [`MAX_TAIL_LINES`] here, because a caller cannot
    /// be trusted with a device read that returns an unbounded file.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn read_server_log(
        &self,
        serial: &str,
        lines: usize,
    ) -> Result<ShellOutput, AppError> {
        let serial = require_serial(serial)?;
        let count = lines.clamp(1, MAX_TAIL_LINES).to_string();

        self.shell_argv(
            serial,
            vec![
                "tail".to_owned(),
                "-n".to_owned(),
                count,
                SERVER_LOG_PATH.to_owned(),
            ],
            false,
        )
        .await
    }

    /// Reads the device's recent `logcat` buffer once, without following it.
    ///
    /// The buffer comes back whole: deciding which lines explain a failure is
    /// the caller's policy, and a filter here would hide the text a caller with a
    /// different question needs.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and the classified
    /// `adb` failure otherwise.
    pub async fn logcat_tail(&self, serial: &str, entries: usize) -> Result<ShellOutput, AppError> {
        let serial = require_serial(serial)?;
        let count = entries.clamp(1, MAX_LOGCAT_ENTRIES).to_string();

        self.shell_argv(
            serial,
            vec!["logcat".to_owned(), "-d".to_owned(), "-t".to_owned(), count],
            false,
        )
        .await
    }

    /// Locates an executable `frida-server` on the device.
    ///
    /// `preferred` is tried first, then [`DEFAULT_SERVER_PATH`]. Each
    /// candidate may be the binary itself or a directory holding
    /// `frida-server`, `frida-server-bin`, or a `frida-server-*` build.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ServerNotRunning`] when no candidate holds a binary, and the
    /// classified transport failure otherwise.
    pub async fn find_server_binary(
        &self,
        serial: &str,
        preferred: Option<&str>,
    ) -> Result<String, AppError> {
        let serial = require_serial(serial)?;
        let requested = parse::normalize_remote_path(preferred)?;
        let candidates = parse::unique([requested, DEFAULT_SERVER_PATH.to_owned()]);

        for candidate in &candidates {
            if let Some(found) = self.discover_server_at(serial, candidate).await {
                return Ok(found);
            }
        }

        Err(AppError::new(
            ErrorCode::ServerNotRunning,
            format!("No frida-server binary was found on {serial}"),
        )
        .with_detail(format!("checked {}", candidates.join(", "))))
    }

    /// Runs one `adb shell` command, keeping the exit-code detail.
    async fn shell_argv(
        &self,
        serial: &str,
        argv: Vec<String>,
        loud: bool,
    ) -> Result<ShellOutput, AppError> {
        let serial = require_serial(serial)?;

        let mut args = Vec::with_capacity(argv.len() + 1);
        args.push("shell".to_owned());
        args.extend(argv);

        let output = self.invoke(Some(serial), args, loud).await?;

        Ok(ShellOutput {
            stdout: output.stdout,
            exit_code: output.exit_code,
        })
    }

    /// Runs one whole command line, without logging its failure.
    async fn shell_command_quiet(
        &self,
        serial: &str,
        command: &str,
    ) -> Result<ShellOutput, AppError> {
        self.shell_argv(serial, vec![command.to_owned()], false)
            .await
    }

    /// Pushes `local` to `requested`, naming the remote file `name` when the
    /// target is a directory.
    async fn push_as(
        &self,
        serial: &str,
        local: &Path,
        requested: &str,
        name: &str,
    ) -> Result<String, AppError> {
        let serial = require_serial(serial)?;
        // Only the file's name is ever quoted: an `AppError` travels to the
        // webview and into a diagnostic bundle, and an absolute host path there
        // is both noise and a privacy leak.
        let label = pushed_name(local);

        let metadata = std::fs::metadata(local).map_err(|error| {
            AppError::new(
                ErrorCode::ServerPushFailed,
                format!("The local file {label} could not be read"),
            )
            .with_detail(error.to_string())
        })?;

        if !metadata.is_file() {
            return Err(AppError::new(
                ErrorCode::ServerPushFailed,
                format!("{label} is not a file"),
            )
            .with_detail("choose the binary itself, not a directory"));
        }

        let requested = parse::normalize_remote_path(Some(requested))?;
        let target = match self.remote_path_kind(serial, &requested).await? {
            PathKind::Directory => {
                let resolved = format!("{}/{name}", requested.trim_end_matches('/'));
                self.log(
                    LogLevel::Warn,
                    SERVER_SOURCE,
                    format!("{requested} is a directory; pushing to {resolved} instead"),
                );
                parse::normalize_remote_path(Some(&resolved))?
            }
            PathKind::File | PathKind::Missing => requested,
            PathKind::Other => {
                return Err(AppError::new(
                    ErrorCode::ServerPushFailed,
                    format!(
                        "{requested} exists on the device but is neither a file nor a directory"
                    ),
                ))
            }
        };

        self.invoke(
            Some(serial),
            vec![
                "push".to_owned(),
                local.to_string_lossy().into_owned(),
                target.clone(),
            ],
            true,
        )
        .await
        .map_err(|error| {
            push_failure(
                "The binary could not be pushed to the device",
                &target,
                error,
            )
        })?;

        self.log(
            LogLevel::Info,
            SERVER_SOURCE,
            format!("pushed {} to {target}", pushed_name(local)),
        );

        Ok(target)
    }

    /// Reports what kind of thing lives at `remote` on the device.
    async fn remote_path_kind(&self, serial: &str, remote: &str) -> Result<PathKind, AppError> {
        let quoted = parse::shell_quote(remote);
        let command = format!(
            "if [ -d {quoted} ]; then printf directory; elif [ -f {quoted} ]; then printf file; \
             elif [ -e {quoted} ]; then printf other; else printf missing; fi"
        );

        let output = self.shell_command_quiet(serial, &command).await?;

        match output.trimmed() {
            "directory" => Ok(PathKind::Directory),
            "file" => Ok(PathKind::File),
            "other" => Ok(PathKind::Other),
            "missing" => Ok(PathKind::Missing),
            answer => Err(AppError::new(
                ErrorCode::Internal,
                format!("{remote} could not be inspected on the device"),
            )
            .with_detail(format!("the device answered {answer:?}"))),
        }
    }

    /// Finds an executable under one candidate path, or `None`.
    async fn discover_server_at(&self, serial: &str, candidate: &str) -> Option<String> {
        let directory = candidate.trim_end_matches('/');
        let quoted = parse::shell_quote(directory);
        let exact = parse::shell_quote(&format!("{directory}/{FRIDA_SERVER_NAME}"));
        let binary = parse::shell_quote(&format!("{directory}/{FRIDA_SERVER_NAME}-bin"));
        let glob = format!("{quoted}/{FRIDA_SERVER_NAME}-*");

        let command = format!(
            "if [ -f {quoted} ]; then printf '%s\\n' {quoted}; exit 0; fi; \
             if [ -d {quoted} ]; then for f in {exact} {binary} {glob}; do \
             if [ -f \"$f\" ]; then printf '%s\\n' \"$f\"; exit 0; fi; done; fi; exit 1"
        );

        let output = self.shell_command_quiet(serial, &command).await.ok()?;
        let found = parse::first_non_empty_line(&output.stdout);

        parse::is_safe_remote_path(&found).then_some(found)
    }

    /// Makes the binary executable and reports a typed failure when it cannot.
    async fn ensure_executable(&self, serial: &str, path: &str) -> Result<(), AppError> {
        self.shell_argv(
            serial,
            vec!["chmod".to_owned(), "755".to_owned(), path.to_owned()],
            false,
        )
        .await
        .map_err(|error| {
            push_failure(
                "The device binary could not be made executable",
                path,
                error,
            )
        })?;

        Ok(())
    }

    /// Reads the version an on-device binary reports.
    async fn verify_server_binary(&self, serial: &str, path: &str) -> Result<String, AppError> {
        let output = self
            .shell_argv(serial, vec![path.to_owned(), "--version".to_owned()], false)
            .await
            .map_err(|error| {
                push_failure("The device binary did not answer --version", path, error)
            })?;

        let version = parse::first_non_empty_line(&output.stdout);
        if version.is_empty() {
            return Err(AppError::new(
                ErrorCode::ServerPushFailed,
                format!("{path} printed no version"),
            )
            .with_detail(
                "check that the file is the frida-server binary and matches the device ABI",
            ));
        }

        Ok(version)
    }

    /// Locates and reads the version of the on-device binary, never changing it.
    async fn inspect_server(&self, serial: &str, preferred: Option<&str>) -> Inspected {
        let path = match self.find_server_binary(serial, preferred).await {
            Ok(path) => path,
            Err(_) => {
                return Inspected {
                    path: None,
                    version: None,
                }
            }
        };
        let version = self.verify_server_binary(serial, &path).await.ok();

        Inspected {
            path: Some(path),
            version,
        }
    }

    /// Launches the server through the first `su` strategy that works.
    async fn launch_server(&self, serial: &str, binary: &str) -> Result<(), AppError> {
        let log = parse::shell_quote(SERVER_LOG_PATH);
        let binary = parse::shell_quote(binary);
        let script = format!("rm -f {log}; nohup {binary} --verbose >{log} 2>&1 &");

        let strategies = [
            ("su -c", format!("su -c {}", parse::shell_quote(&script))),
            (
                "su 0 sh -c",
                format!("su 0 sh -c {}", parse::shell_quote(&script)),
            ),
            ("sh -c", format!("sh -c {}", parse::shell_quote(&script))),
        ];

        let mut last: Option<AppError> = None;

        for (label, command) in strategies {
            match self.shell_command_quiet(serial, &command).await {
                Ok(output) => {
                    self.log(
                        LogLevel::Info,
                        SERVER_SOURCE,
                        format!("launch command accepted by {label}"),
                    );

                    let echoed = output.trimmed();
                    if !echoed.is_empty() {
                        self.log(LogLevel::Info, SERVER_SOURCE, echoed.to_owned());
                    }

                    return Ok(());
                }
                Err(error) => {
                    self.log(
                        LogLevel::Warn,
                        SERVER_SOURCE,
                        format!("{label} could not launch the server: {}", error.message),
                    );
                    last = Some(error);
                }
            }
        }

        Err(AppError::new(
            ErrorCode::ServerNotRunning,
            format!("frida-server could not be launched on {serial}"),
        )
        .with_detail(last.map_or_else(
            || "no launch strategy ran".to_owned(),
            |error| error.message,
        )))
    }

    /// The pids of every server process, via `pidof` and then `ps`.
    async fn server_pids(&self, serial: &str) -> Result<Vec<String>, AppError> {
        let serial = require_serial(serial)?;

        if let Ok(output) = self
            .shell_argv(
                serial,
                vec!["pidof".to_owned(), FRIDA_SERVER_NAME.to_owned()],
                false,
            )
            .await
        {
            let pids: Vec<String> = output
                .stdout
                .split_whitespace()
                .filter(|field| field.chars().all(|c| c.is_ascii_digit()))
                .map(str::to_owned)
                .collect();

            if !pids.is_empty() {
                return Ok(pids);
            }
        }

        // `|| true` keeps "no match" out of the exit code: an empty list is a
        // normal answer here, and a real transport failure still surfaces.
        let output = self
            .shell_command_quiet(serial, "ps -A | grep '[f]rida-server' || true")
            .await?;

        Ok(parse::parse_server_pids(&output.stdout))
    }

    /// The version the resolved desktop CLI reports, when it resolves.
    fn cli_version(&self) -> Option<String> {
        self.toolchain
            .resolve(Tool::Frida)
            .ok()
            .map(|binding| binding.version.to_string())
    }

    /// Resolves `adb`, translating a resolution failure into a transport one.
    fn adb_program(&self) -> Result<PathBuf, AppError> {
        match self.toolchain.resolve(Tool::Adb) {
            Ok(binding) => Ok(binding.path),
            Err(error) => Err(AppError::new(
                ErrorCode::AdbUnavailable,
                "adb could not be resolved on this host",
            )
            .with_detail(error.message)
            .with_recovery(RecoveryAction::new(RecoveryKind::OpenSettings).with_target("adb"))),
        }
    }

    /// Runs `args` with a transient-failure retry and a classified error.
    async fn invoke(
        &self,
        serial: Option<&str>,
        args: Vec<String>,
        loud: bool,
    ) -> Result<CommandOutput, AppError> {
        let program = self.adb_program()?;
        let mut attempt = 0;

        loop {
            attempt += 1;

            let mut argv = Vec::with_capacity(args.len() + 2);
            if let Some(serial) = serial {
                argv.push("-s".to_owned());
                argv.push(serial.to_owned());
            }
            argv.extend_from_slice(&args);

            let spec = CommandSpec::new(program.clone(), argv, self.timing.command_timeout);

            match self.executor.execute(spec).await {
                Ok(output) if output.is_success() => return Ok(output),
                Ok(output) => {
                    let error = classify(serial, &args, &output);

                    if attempt < self.timing.attempts && is_transient(output.failure_text()) {
                        self.log(
                            LogLevel::Warn,
                            SOURCE,
                            format!(
                                "adb {} failed ({}) and is retried",
                                args.join(" "),
                                output.failure_text()
                            ),
                        );
                        tokio::time::sleep(self.timing.retry_delay).await;
                        continue;
                    }

                    if loud {
                        self.log(
                            LogLevel::Error,
                            SOURCE,
                            format!("adb {}: {}", args.join(" "), output.failure_text()),
                        );
                    }

                    return Err(error);
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Emits one `app:log` line, best effort.
    fn log(&self, level: LogLevel, source: &str, message: impl Into<String>) {
        AppLog::new(level, source, message).emit(self.sink.as_ref());
    }
}

impl fmt::Debug for Adb {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Adb")
            .field("timing", &self.timing)
            .finish_non_exhaustive()
    }
}

/// What was found on the device when looking for the server binary.
struct Inspected {
    /// Remote path, when one was found.
    path: Option<String>,
    /// Version the binary reported, when it answered.
    version: Option<String>,
}

/// What exists at a remote path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathKind {
    /// A directory; a push has to append a file name.
    Directory,
    /// A regular file.
    File,
    /// Nothing yet.
    Missing,
    /// Something else: a socket, a device node, a symlink loop.
    Other,
}

/// Whether two version strings are the same version, compared exactly.
///
/// The rule is shared by the transport and the pre-flight report so both agree
/// on what "matching" means: identical after trimming whitespace and the
/// cosmetic leading `v`, and never true when either side is empty.
#[must_use]
pub fn versions_match(actual: &str, expected: &str) -> bool {
    parse::versions_match(actual, expected)
}

/// The name a push log line uses for `local`.
fn pushed_name(local: &Path) -> String {
    local.file_name().map_or_else(
        || "the artifact".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Rejects an empty serial before any process is spawned.
fn require_serial(serial: &str) -> Result<&str, AppError> {
    let serial = serial.trim();

    if serial.is_empty() {
        return Err(AppError::new(
            ErrorCode::DeviceNotFound,
            "No Android device is selected: every device command needs an explicit serial",
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::Redetect)));
    }

    Ok(serial)
}

/// Whether a failure text names a condition that repeating may clear.
fn is_transient(text: &str) -> bool {
    let text = text.to_ascii_lowercase();

    TRANSIENT_MARKERS.iter().any(|marker| text.contains(marker))
}

/// Turns `adb`'s own words into the codes the frontend switches on.
fn classify(serial: Option<&str>, args: &[String], output: &CommandOutput) -> AppError {
    let subject = serial.map_or_else(|| "adb".to_owned(), |serial| format!("Device {serial}"));
    let text = output.failure_text().to_ascii_lowercase();

    let (code, message) = if text.contains("unauthorized") {
        (
            ErrorCode::DeviceUnauthorized,
            format!("{subject} has not authorized this computer"),
        )
    } else if text.contains("offline") {
        (ErrorCode::DeviceNotFound, format!("{subject} is offline"))
    } else if text.contains("not found") || text.contains("no devices") {
        (
            ErrorCode::DeviceNotFound,
            format!("{subject} is not attached"),
        )
    } else if text.contains("more than one device") || text.contains("more than one emulator") {
        (
            ErrorCode::Internal,
            "More than one device is attached, so the request was ambiguous".to_owned(),
        )
    } else if is_transient(&text) {
        (
            ErrorCode::AdbUnavailable,
            "The adb server is not answering".to_owned(),
        )
    } else {
        (
            ErrorCode::Internal,
            format!(
                "adb {} failed",
                args.first().map(String::as_str).unwrap_or("command")
            ),
        )
    };

    AppError::new(code, message).with_detail(format!(
        "adb {}\n{}",
        args.join(" "),
        output.failure_text()
    ))
}

/// Reports a device-side write failure as such, keeping a broken transport's code.
fn push_failure(message: &str, path: &str, error: AppError) -> AppError {
    if matches!(
        error.code,
        ErrorCode::DeviceNotFound | ErrorCode::DeviceUnauthorized | ErrorCode::AdbUnavailable
    ) {
        return error;
    }

    AppError::new(ErrorCode::ServerPushFailed, format!("{message} ({path})"))
        .with_detail(error.detail.unwrap_or(error.message))
}
