//! `operations` — the eighteen allowlisted palette operations
//! (docs/ARCHITECTURE.md §4.12, §7.5).
//!
//! The Ctrl+K palette carries eighteen v1.0.9 diagnostic and operational
//! shortcuts. They are not eighteen commands: the IPC surface gains exactly one
//! (`diagnostics_run_operation`), and this module is the allowlist behind it.
//!
//! Four invariants:
//!
//! - **Strictly allowlisted.** [`OperationId::parse`] accepts the eighteen
//!   documented ids and nothing else. There is no free-form command, no argv from
//!   the caller, and no serial concatenated into a shell line: the only caller
//!   value is the serial, and it reaches the device as its own `adb -s` argument.
//! - **One redaction pass.** Every line is published through the
//!   [`LogBuffer`], so what the terminal shows, what `log_list` returns, and what
//!   the support bundle exports are the same scrubbed text. The lines handed back
//!   to the webview are the stored ones, not the raw ones.
//! - **Composed, never re-implemented.** Device work goes through [`Adb`],
//!   resolution through [`Toolchain`], the seven checks through [`Preflight`], and
//!   scrubbing through [`Diagnostics`]. This module decides *which* calls make one
//!   operation and how their answer reads; it owns no transport of its own.
//! - **A request that cannot be attempted is an error; everything else is a
//!   report.** An unknown id, or a device-bound operation with no serial, is
//!   [`ErrorCode::ParamsInvalid`]. A device that is offline, a server that is not
//!   running, a CLI that exited non-zero: those come back as `ok: false` with the
//!   redacted failure line, because "the server did not start" is the answer the
//!   user asked for, not a transport fault.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;

use crate::core::adb::{
    Adb, CommandExecutor, CommandSpec, ServerStartRequest, DEFAULT_SERVER_PATH, SERVER_LOG_PATH,
};
use crate::core::diagnostics::{Diagnostics, LogBuffer};
use crate::core::preflight::{CheckStatus, Preflight, PreflightContext};
use crate::core::toolchain::{Tool, Toolchain};
use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};
use crate::events::LogLevel;

#[cfg(test)]
mod tests;

/// Log source every operation line carries.
const SOURCE: &str = "operation";

/// Device-side log lines one read may ask for.
const LOG_TAIL_LINES: usize = 200;

/// Recent `logcat` entries one read may ask for.
const LOGCAT_ENTRIES: usize = 400;

/// Lines one report keeps, so one operation cannot evict a session's history.
const MAX_REPORT_LINES: usize = 200;

/// Keywords that make a `logcat` line worth reporting.
///
/// The legacy shortcut piped `logcat` into `grep -i -E`; the filter runs here,
/// host side, so no shell pipeline is built from any value.
const LOGCAT_MARKERS: [&str; 8] = [
    "frida", "gum", "ptrace", "avc", "denied", "crash", "debugger", "zygote",
];

/// Ports a Frida client and its device bridge talk over.
const FRIDA_PORTS: [u16; 2] = [27042, 27043];

/// How long one Frida CLI call may take.
const CLI_TIMEOUT: Duration = Duration::from_secs(25);

/// The device process every server operation names.
const SERVER_PROCESS: &str = "frida-server";

/// The eighteen canonical operation ids.
///
/// The wire form is the documented kebab-case id, so the frontend mirror is one
/// string union and the palette catalog can use it as a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum OperationId {
    /// Primary device ABI, which selects the server artifact.
    DeviceAbi,
    /// Android release and SDK level.
    AndroidVersion,
    /// Whether the device shell is root.
    RootCheck,
    /// Where `adb`, `frida`, and `frida-ps` resolved from.
    ToolchainReport,
    /// Pid of the device `frida-server`.
    FridaServerPid,
    /// Identity the device `frida-server` runs as.
    FridaServerUser,
    /// Remote path of the device server binary.
    FridaServerPath,
    /// Version the device server reports, beside the desktop CLI version.
    FridaServerVersion,
    /// Android, ABI, SELinux, CLI/server versions, and all seven checks.
    FridaCompatReport,
    /// Push-verify-launch the device server.
    FridaServerStart,
    /// Stop every device server process.
    FridaServerStop,
    /// Tail of `/data/local/tmp/frida-server.log`.
    FridaServerLog,
    /// Recent `logcat` lines that mention Frida or a denial.
    FridaLogcat,
    /// Forward the two Frida ports over USB.
    AdbForwardFrida,
    /// `frida-ls-devices`, which proves the Frida transport works.
    FridaDevices,
    /// `frida-ps -U`, the official Android smoke test.
    FridaSmokeUsb,
    /// `frida-ps -D <serial>`.
    FridaProcesses,
    /// `frida-ps -D <serial> -a`.
    FridaApps,
}

impl OperationId {
    /// Every operation, in the order the palette lists them.
    pub const ALL: [Self; 18] = [
        Self::DeviceAbi,
        Self::AndroidVersion,
        Self::RootCheck,
        Self::ToolchainReport,
        Self::FridaServerPid,
        Self::FridaServerUser,
        Self::FridaServerPath,
        Self::FridaServerVersion,
        Self::FridaCompatReport,
        Self::FridaServerStart,
        Self::FridaServerStop,
        Self::FridaServerLog,
        Self::FridaLogcat,
        Self::AdbForwardFrida,
        Self::FridaDevices,
        Self::FridaSmokeUsb,
        Self::FridaProcesses,
        Self::FridaApps,
    ];

    /// The exact string the command accepts and the wire reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceAbi => "device-abi",
            Self::AndroidVersion => "android-version",
            Self::RootCheck => "root-check",
            Self::ToolchainReport => "toolchain-report",
            Self::FridaServerPid => "frida-server-pid",
            Self::FridaServerUser => "frida-server-user",
            Self::FridaServerPath => "frida-server-path",
            Self::FridaServerVersion => "frida-server-version",
            Self::FridaCompatReport => "frida-compat-report",
            Self::FridaServerStart => "frida-server-start",
            Self::FridaServerStop => "frida-server-stop",
            Self::FridaServerLog => "frida-server-log",
            Self::FridaLogcat => "frida-logcat",
            Self::AdbForwardFrida => "adb-forward-frida",
            Self::FridaDevices => "frida-devices",
            Self::FridaSmokeUsb => "frida-smoke-usb",
            Self::FridaProcesses => "frida-processes",
            Self::FridaApps => "frida-apps",
        }
    }

    /// Reads an id the UI sent, or reports that it is not one of the eighteen.
    ///
    /// The comparison is exact after trimming. There is deliberately no prefix
    /// match, alias, or case folding: a near miss must be refused, not guessed,
    /// because guessing turns a typo into a device operation.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let trimmed = value.trim();

        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == trimmed)
    }

    /// Whether the operation needs an explicit device serial.
    ///
    /// The three that do not are the ones v1.0.9 marked `RequiresDevice: false`:
    /// the toolchain report, which describes this host, and the two Frida CLI
    /// probes that reach the only attached device themselves (`frida-ls-devices`
    /// and `frida-ps -U`). `frida-ps -D <serial>` does need one, because it must
    /// name the device it asks about.
    #[must_use]
    pub const fn requires_device(self) -> bool {
        !matches!(
            self,
            Self::ToolchainReport | Self::FridaDevices | Self::FridaSmokeUsb
        )
    }
}

impl std::fmt::Display for OperationId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What one operation produced, already redacted.
///
/// `id` is the canonical id, so the palette can key a row on it without echoing
/// what it sent; `lines` are the stored log lines, in the order they were
/// emitted; `summary` is the one line a palette row or a toast shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationOutput {
    /// The operation that ran.
    pub id: OperationId,
    /// Whether every step reported success.
    pub ok: bool,
    /// One redacted line describing the outcome.
    pub summary: String,
    /// The redacted lines, each also emitted as `app:log`.
    pub lines: Vec<String>,
}

/// The eighteen operations, wired to the modules that own the work.
pub struct Operations {
    adb: Arc<Adb>,
    toolchain: Arc<Toolchain>,
    preflight: Arc<Preflight>,
    diagnostics: Arc<Diagnostics>,
    /// The bounded child-process runner, adopted from the transport so one
    /// implementation of "spawn, cap, terminate the tree" serves both.
    executor: Arc<dyn CommandExecutor>,
}

impl Operations {
    /// Builds the service from the handles [`AppState`](crate::state::AppState)
    /// already owns.
    #[must_use]
    pub fn new(
        adb: Arc<Adb>,
        toolchain: Arc<Toolchain>,
        preflight: Arc<Preflight>,
        diagnostics: Arc<Diagnostics>,
    ) -> Self {
        let executor = adb.executor();

        Self {
            adb,
            toolchain,
            preflight,
            diagnostics,
            executor,
        }
    }

    /// Runs one named operation against one device.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] when `id` is not one of the eighteen
    /// documented ids, or when a device-bound operation is asked for without a
    /// serial. A device or CLI failure is reported through
    /// [`OperationOutput::ok`] instead, with the redacted cause in `lines`.
    pub async fn run(&self, id: &str, serial: Option<&str>) -> Result<OperationOutput, AppError> {
        let id = OperationId::parse(id).ok_or_else(|| unknown_operation(id))?;
        let serial = serial.map(str::trim).filter(|serial| !serial.is_empty());

        if id.requires_device() && serial.is_none() {
            return Err(AppError::new(
                ErrorCode::ParamsInvalid,
                format!("{id} needs an Android device, and no serial was given"),
            )
            .with_recovery(RecoveryAction::new(RecoveryKind::Redetect)));
        }

        // A serial is a device identifier: it is scrubbed from every line this
        // operation publishes, including the ones the device itself prints.
        if let Some(serial) = serial {
            self.diagnostics.register_secret(serial);
        }

        self.announce(id);

        Ok(self.publish(id, self.dispatch(id, serial).await))
    }

    /// Emits the one line that says what is about to run.
    fn announce(&self, id: OperationId) {
        self.logs()
            .push(LogLevel::Info, SOURCE, &format!("{id}: running"));
    }

    /// Publishes one outcome: redacted log lines first, then the same text back.
    fn publish(&self, id: OperationId, outcome: Outcome) -> OperationOutput {
        let level = if outcome.ok {
            LogLevel::Info
        } else {
            LogLevel::Error
        };

        let lines = outcome
            .lines
            .iter()
            .map(|line| self.logs().push(level, SOURCE, line).message)
            .collect();

        OperationOutput {
            id,
            ok: outcome.ok,
            summary: self.diagnostics.scrub(&outcome.summary),
            lines,
        }
    }

    /// Routes one allowlisted id to the core call that answers it.
    async fn dispatch(&self, id: OperationId, serial: Option<&str>) -> Outcome {
        // Device-bound ids were rejected above when this was empty; the CLI ids
        // that do not require one simply ignore it.
        let device = serial.unwrap_or_default();

        let result = match id {
            OperationId::DeviceAbi => self.device_abi(device).await,
            OperationId::AndroidVersion => self.android_version(device).await,
            OperationId::RootCheck => self.root_check(device).await,
            OperationId::ToolchainReport => Ok(self.toolchain_report()),
            OperationId::FridaServerPid => self.server_pid(device).await,
            OperationId::FridaServerUser => self.server_user(device).await,
            OperationId::FridaServerPath => self.server_path(device).await,
            OperationId::FridaServerVersion => self.server_version(device).await,
            OperationId::FridaCompatReport => self.compat_report(device).await,
            OperationId::FridaServerStart => self.server_start(device).await,
            OperationId::FridaServerStop => self.server_stop(device).await,
            OperationId::FridaServerLog => self.server_log(device).await,
            OperationId::FridaLogcat => self.logcat(device).await,
            OperationId::AdbForwardFrida => self.forward_frida(device).await,
            OperationId::FridaDevices => self.frida_devices().await,
            OperationId::FridaSmokeUsb => self.frida_ps(&["-U"]).await,
            OperationId::FridaProcesses => self.frida_ps(&["-D", device]).await,
            OperationId::FridaApps => self.frida_ps(&["-D", device, "-a"]).await,
        };

        result.unwrap_or_else(Outcome::failed)
    }

    /// `device-abi`: the primary ABI, which is what selects a server artifact.
    async fn device_abi(&self, serial: &str) -> Result<Outcome, AppError> {
        let abi = self.adb.probe_abi(serial).await?;

        Ok(Outcome::pass(
            format!("primary ABI: {abi}"),
            vec![format!(
                "getprop ro.product.cpu.abilist / ro.product.cpu.abi: {abi}"
            )],
        ))
    }

    /// `android-version`: the release string and SDK level side by side.
    async fn android_version(&self, serial: &str) -> Result<Outcome, AppError> {
        let release = self.adb.getprop(serial, "ro.build.version.release").await?;
        let sdk = self.adb.getprop(serial, "ro.build.version.sdk").await?;

        Ok(Outcome::pass(
            format!("Android {} (SDK {})", shown(&release), shown(&sdk)),
            vec![
                format!("ro.build.version.release: {}", shown(&release)),
                format!("ro.build.version.sdk: {}", shown(&sdk)),
            ],
        ))
    }

    /// `root-check`: whether a `su` shell answers as uid 0.
    async fn root_check(&self, serial: &str) -> Result<Outcome, AppError> {
        let probe = self.adb.probe_root(serial).await?;
        let identity = format!("shell identity: {}", shown(&probe.identity));

        if probe.rooted {
            return Ok(Outcome::pass(
                format!("root shell: {}", shown(&probe.identity)),
                vec![identity],
            ));
        }

        Ok(Outcome::fail(
            "the shell is not root, so frida-server cannot start as root".to_owned(),
            vec![
                identity,
                "allow root access for this shell, or use a device image with root".to_owned(),
            ],
        ))
    }

    /// `toolchain-report`: where each tool resolved from, without running a device.
    fn toolchain_report(&self) -> Outcome {
        let snapshot = self.toolchain.snapshot();
        let mut lines = Vec::with_capacity(Tool::ALL.len());
        let mut missing = Vec::new();

        for tool in Tool::ALL {
            match snapshot.binding(tool) {
                Some(binding) => lines.push(format!(
                    "{}: {} via {} ({})",
                    tool.name(),
                    binding.version,
                    binding.source.label(),
                    binding.path.display()
                )),
                None => {
                    missing.push(tool.name());
                    let reason = snapshot
                        .state(tool)
                        .and_then(|state| state.error())
                        .map_or_else(|| "not resolved".to_owned(), |error| error.message.clone());
                    lines.push(format!("{}: missing, {reason}", tool.name()));
                }
            }
        }

        if missing.is_empty() {
            return Outcome::pass("adb, frida and frida-ps all resolve".to_owned(), lines);
        }

        Outcome::fail(format!("{} did not resolve", missing.join(", ")), lines)
    }

    /// `frida-server-pid`: the device pid, or the fact that nothing runs.
    async fn server_pid(&self, serial: &str) -> Result<Outcome, AppError> {
        match self.adb.server_pid(serial).await? {
            Some(pids) => Ok(Outcome::pass(
                format!("frida-server pid {pids}"),
                vec![format!("pidof frida-server: {pids}")],
            )),
            None => Ok(Outcome::fail(
                "no frida-server process is running".to_owned(),
                vec![
                    "pidof and ps -A found no frida-server process".to_owned(),
                    "start the server, or check that it was pushed for this ABI".to_owned(),
                ],
            )),
        }
    }

    /// `frida-server-user`: the identity the server process runs as.
    async fn server_user(&self, serial: &str) -> Result<Outcome, AppError> {
        let processes = self.adb.processes(serial).await?;
        let servers: Vec<_> = processes
            .iter()
            .filter(|process| process.name.contains(SERVER_PROCESS))
            .collect();

        if servers.is_empty() {
            return Ok(Outcome::fail(
                "no frida-server process is running".to_owned(),
                vec!["ps -A lists no frida-server process".to_owned()],
            ));
        }

        let lines: Vec<String> = servers
            .iter()
            .map(|process| {
                format!(
                    "pid {} runs as {}",
                    process.pid,
                    process.user.as_deref().map_or("unknown", shown)
                )
            })
            .collect();
        let first = servers[0]
            .user
            .as_deref()
            .map_or("unknown", shown)
            .to_owned();

        Ok(Outcome::pass(
            format!("frida-server runs as {first}"),
            lines,
        ))
    }

    /// `frida-server-path`: the binary the device actually has.
    async fn server_path(&self, serial: &str) -> Result<Outcome, AppError> {
        let path = self.adb.find_server_binary(serial, None).await?;

        Ok(Outcome::pass(
            format!("server binary: {path}"),
            vec![
                format!("resolved {path}"),
                format!("default candidate {DEFAULT_SERVER_PATH}"),
            ],
        ))
    }

    /// `frida-server-version`: the device version beside the desktop CLI version.
    async fn server_version(&self, serial: &str) -> Result<Outcome, AppError> {
        let status = self.adb.server_status(serial, None).await?;
        let mut lines = vec![format!("state: {}", state_label(status.state))];

        if let Some(pid) = &status.pid {
            lines.push(format!("pid: {pid}"));
        }
        if let Some(path) = &status.path {
            lines.push(format!("binary: {path}"));
        }
        lines.push(format!(
            "device server: {}",
            status.server_version.as_deref().map_or("unknown", shown)
        ));
        lines.push(format!(
            "desktop CLI: {}",
            status.cli_version.as_deref().map_or("unknown", shown)
        ));
        if let Some(error) = &status.error {
            lines.push(format!("cause: {error}"));
        }

        let summary = match (&status.server_version, &status.cli_version) {
            (Some(server), Some(cli)) if status.version_match => {
                format!("{server} matches the desktop CLI {cli}")
            }
            (Some(server), Some(cli)) => format!("the device server is {server}, the CLI is {cli}"),
            (Some(server), None) => format!("the device server is {server}"),
            _ => format!(
                "no server version was readable ({})",
                state_label(status.state)
            ),
        };

        Ok(if status.is_ready() {
            Outcome::pass(summary, lines)
        } else {
            Outcome::fail(summary, lines)
        })
    }

    /// `frida-compat-report`: Android facts, versions, and all seven checks.
    async fn compat_report(&self, serial: &str) -> Result<Outcome, AppError> {
        let report = self.preflight.run(&PreflightContext::new(serial)).await;
        let release = self
            .adb
            .getprop(serial, "ro.build.version.release")
            .await
            .ok();
        let selinux = self.adb.selinux_mode(serial).await.ok();

        let mut lines = Vec::with_capacity(report.checks.len() + 5);
        lines.push(format!(
            "Android release: {}",
            release.as_deref().map_or("unknown", shown)
        ));
        lines.push(format!(
            "ABI: {}",
            report.abi.as_deref().map_or("unknown", shown)
        ));
        lines.push(format!(
            "SELinux: {}",
            selinux.as_deref().map_or("unknown", shown)
        ));
        lines.push(format!(
            "desktop CLI: {}",
            report.cli_version.as_deref().map_or("unknown", shown)
        ));
        lines.push(format!(
            "device server: {}",
            report.server_version.as_deref().map_or("unknown", shown)
        ));
        for check in &report.checks {
            // ` · ` rather than `: ` after the label: a label that ends in
            // `authorization` would otherwise read as a credential assignment and
            // be redacted before the user could see which check failed.
            lines.push(format!(
                "{} · {} · {}",
                check.label,
                check_status(check.status),
                check.message
            ));
        }

        if report.ready {
            return Ok(Outcome::pass(
                format!("all {} pre-flight checks pass", report.checks.len()),
                lines,
            ));
        }

        let failed: Vec<&str> = report
            .failures()
            .iter()
            .map(|check| check.label.as_str())
            .collect();

        Ok(Outcome::fail(
            format!(
                "{} of {} checks failed: {}",
                failed.len(),
                report.checks.len(),
                failed.join(", ")
            ),
            lines,
        ))
    }

    /// `frida-server-start`: push if needed, verify, and launch.
    ///
    /// A binary already on the device is verified against the desktop CLI before
    /// it is launched, and a mismatched or missing one is reported rather than
    /// force-started. Fetching a new artifact stays an explicit
    /// `server_ensure`/`preflight_repair` decision: it needs a digest, and an
    /// unverifiable download is exactly what this application must not do on a
    /// keystroke.
    async fn server_start(&self, serial: &str) -> Result<Outcome, AppError> {
        let status = self
            .adb
            .server_start(ServerStartRequest::new(serial).with_force_restart())
            .await?;

        let mut lines = vec![format!("state: {}", state_label(status.state))];
        if let Some(pid) = &status.pid {
            lines.push(format!("pid: {pid}"));
        }
        if let Some(version) = &status.server_version {
            lines.push(format!("device server: {version}"));
        }
        if let Some(error) = &status.error {
            lines.push(format!("cause: {error}"));
        }

        Ok(if status.pid.is_some() {
            Outcome::pass(
                format!(
                    "frida-server started ({})",
                    status.pid.as_deref().unwrap_or_default()
                ),
                lines,
            )
        } else {
            Outcome::fail("frida-server did not report a pid".to_owned(), lines)
        })
    }

    /// `frida-server-stop`: stop every server process and say what happened.
    async fn server_stop(&self, serial: &str) -> Result<Outcome, AppError> {
        let stop = self.adb.server_stop(serial).await?;

        Ok(Outcome::pass(stop.detail.clone(), vec![stop.detail]))
    }

    /// `frida-server-log`: the tail of the server's own log file.
    async fn server_log(&self, serial: &str) -> Result<Outcome, AppError> {
        let output = self.adb.read_server_log(serial, LOG_TAIL_LINES).await?;
        let lines: Vec<String> = output
            .stdout
            .lines()
            .map(str::trim_end)
            .filter(|line| !line.trim().is_empty())
            .take(LOG_TAIL_LINES)
            .map(str::to_owned)
            .collect();

        if lines.is_empty() {
            return Ok(Outcome::fail(
                format!("{SERVER_LOG_PATH} is empty"),
                vec![
                    format!("{SERVER_LOG_PATH} holds no output"),
                    "stop the server and start it again so the launcher writes this file"
                        .to_owned(),
                ],
            ));
        }

        let count = lines.len();

        Ok(Outcome::pass(
            format!("{count} line(s) of {SERVER_LOG_PATH}"),
            lines,
        ))
    }

    /// `frida-logcat`: the recent `logcat` lines that mention Frida or a denial.
    async fn logcat(&self, serial: &str) -> Result<Outcome, AppError> {
        let output = self.adb.logcat_tail(serial, LOGCAT_ENTRIES).await?;
        let matched: Vec<String> = output
            .stdout
            .lines()
            .filter(|line| {
                let lower = line.to_ascii_lowercase();
                LOGCAT_MARKERS.iter().any(|marker| lower.contains(marker))
            })
            .take(MAX_REPORT_LINES)
            .map(|line| line.trim_end().to_owned())
            .collect();

        if matched.is_empty() {
            return Ok(Outcome::fail(
                "no frida, gum, ptrace, avc, denied, crash, debugger, or zygote line in the recent logcat"
                    .to_owned(),
                vec![format!(
                    "read the last {LOGCAT_ENTRIES} logcat entries and matched nothing"
                )],
            ));
        }

        let count = matched.len();

        Ok(Outcome::pass(
            format!("{count} logcat line(s) mention Frida or a denial"),
            matched,
        ))
    }

    /// `adb-forward-frida`: forward both Frida ports over USB.
    async fn forward_frida(&self, serial: &str) -> Result<Outcome, AppError> {
        let mut lines = Vec::with_capacity(FRIDA_PORTS.len());

        for port in FRIDA_PORTS {
            self.adb.forward(serial, port, port).await?;
            lines.push(format!("forwarded tcp:{port} to tcp:{port}"));
        }

        Ok(Outcome::pass(
            format!(
                "forwarded tcp:{} and tcp:{}",
                FRIDA_PORTS[0], FRIDA_PORTS[1]
            ),
            lines,
        ))
    }

    /// `frida-devices`: `frida-ls-devices`, which does not need a serial.
    async fn frida_devices(&self) -> Result<Outcome, AppError> {
        let program = self.frida_sibling("frida-ls-devices")?;

        Ok(self.run_cli("frida-ls-devices", program, Vec::new()).await)
    }

    /// The three `frida-ps` probes; the arguments decide which one.
    async fn frida_ps(&self, args: &[&str]) -> Result<Outcome, AppError> {
        let program = self.toolchain.resolve(Tool::FridaPs)?.path;
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();

        Ok(self.run_cli(Tool::FridaPs.name(), program, args).await)
    }

    /// Resolves a Frida CLI sibling beside the resolved CLI, then on `PATH`.
    ///
    /// `frida-ls-devices` is installed by the same wheel as `frida` and is not a
    /// [`Tool`] of its own: the resolver pins two tools a run cannot live without,
    /// and this one is a diagnostic convenience. Searching the CLI's own directory
    /// first keeps a virtual environment's bundle together.
    fn frida_sibling(&self, name: &str) -> Result<PathBuf, AppError> {
        let platform = self.toolchain.platform();
        let cli = self.toolchain.resolve(Tool::Frida)?;

        if let Some(directory) = cli.path.parent() {
            if let Some(found) = platform.find_in(&[directory.to_path_buf()], name) {
                return Ok(found);
            }
        }

        platform
            .find_on_path(name)
            .ok_or_else(|| AppError::toolchain_missing(name))
    }

    /// Runs one short-lived Frida CLI and reports what it printed.
    ///
    /// A non-zero exit is an answer, not a fault: `frida-ps -U` without a server
    /// is the diagnostic result the shortcut exists for. Only a child that could
    /// not be started at all becomes an `AppError`, and even that is turned into a
    /// failed report by [`Operations::dispatch`].
    async fn run_cli(&self, name: &str, program: PathBuf, args: Vec<String>) -> Outcome {
        let command = if args.is_empty() {
            name.to_owned()
        } else {
            format!("{name} {}", args.join(" "))
        };
        // Both Frida CLIs are Python console scripts: without an explicit UTF-8
        // environment, a Chinese app name fails to print on a Windows cp936
        // console and the operation reports an empty result instead.
        let spec = CommandSpec::new(program, args, CLI_TIMEOUT)
            .with_env("PYTHONIOENCODING", "utf-8")
            .with_env("PYTHONUTF8", "1");

        let output = match self.executor.execute(spec).await {
            Ok(output) => output,
            Err(error) => {
                return Outcome::failed(
                    AppError::new(
                        ErrorCode::ToolchainProbeFailed,
                        format!("{name} could not be run on this host"),
                    )
                    .with_detail(error.detail.unwrap_or(error.message)),
                )
            }
        };

        let mut lines = collect_lines(&output.stdout);
        if !output.is_success() {
            lines.extend(collect_lines(&output.stderr));
        }

        if lines.is_empty() {
            return Outcome::fail(
                format!("{command} printed nothing"),
                vec![format!("{command} exited with no output")],
            );
        }

        let summary = format!("{command}: {} line(s)", lines.len());

        if output.is_success() {
            Outcome::pass(summary, lines)
        } else {
            Outcome::fail(summary, lines)
        }
    }

    /// The log ring every line of every operation goes through.
    fn logs(&self) -> &LogBuffer {
        self.diagnostics.logs()
    }
}

/// One operation's answer, before it is redacted, logged, and returned.
struct Outcome {
    ok: bool,
    summary: String,
    lines: Vec<String>,
}

impl Outcome {
    fn pass(summary: String, lines: Vec<String>) -> Self {
        Self {
            ok: true,
            summary,
            lines,
        }
    }

    fn fail(summary: String, lines: Vec<String>) -> Self {
        Self {
            ok: false,
            summary,
            lines,
        }
    }

    /// Turns a typed failure into the failure line the user reads.
    fn failed(error: AppError) -> Self {
        let mut lines = vec![error.message.clone()];
        if let Some(detail) = error.detail {
            lines.push(detail);
        }

        Self {
            ok: false,
            summary: error.message,
            lines,
        }
    }
}

/// The error an id outside the allowlist produces, naming the ids that work.
fn unknown_operation(raw: &str) -> AppError {
    AppError::new(
        ErrorCode::ParamsInvalid,
        format!("Unknown operation: {}", raw.trim()),
    )
    .with_detail(format!(
        "known ids: {}",
        OperationId::ALL.map(OperationId::as_str).join(", ")
    ))
}

/// Non-empty, trimmed lines of one stream.
fn collect_lines(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect();
    // One operation must not be able to evict a session's history, so a CLI that
    // prints thousands of lines is reported by its first lines only.
    lines.truncate(MAX_REPORT_LINES);

    lines
}

/// A device value, or the word for one the device did not report.
fn shown(value: &str) -> &str {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        "unknown"
    } else {
        trimmed
    }
}

/// The readable form of a server lifecycle state.
fn state_label(state: crate::core::adb::ServerState) -> &'static str {
    use crate::core::adb::ServerState;

    match state {
        ServerState::Running => "running",
        ServerState::Stopped => "stopped",
        ServerState::Mismatch => "version mismatch",
        ServerState::Degraded => "running, version unreadable",
        ServerState::Unavailable => "device unavailable",
    }
}

/// The readable form of one pre-flight check status.
fn check_status(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "pass",
        CheckStatus::Fail => "fail",
    }
}
