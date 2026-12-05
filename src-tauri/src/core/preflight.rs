//! The seven Pre-flight Checks, in one deterministic order, with their repairs
//! (docs/ARCHITECTURE.md §4.5).
//!
//! A run answers one question — "can a script be injected right now?" — as a
//! report the workbench can render, and it answers it **without changing
//! anything on the device**: every probe is a read. Anything that writes
//! (a push, a `chmod`, a kill, a relaunch) happens only inside [`Preflight::repair`],
//! which is where the user asked for a change.
//!
//! The checks and the reason each one exists, in order:
//!
//! | # | Check           | Fails when                                             |
//! | - | --------------- | ------------------------------------------------------ |
//! | 1 | `device`        | no device, wrong serial, unauthorized, offline         |
//! | 2 | `root`          | the shell has no `uid=0`                               |
//! | 3 | `abi`           | the ABI cannot be read                                 |
//! | 4 | `cli`           | the desktop `frida` does not resolve                   |
//! | 5 | `server-binary` | no cached artifact for this CLI version and ABI        |
//! | 6 | `server`        | not running, or its version differs from the CLI       |
//! | 7 | `target`        | the package is not installed, or no process matches    |
//!
//! Two invariants hold for every report:
//!
//! - **Order and completeness.** All seven checks are present, in that order,
//!   even when the first one fails: a short-circuited check is reported as
//!   "not checked", never omitted, so the UI always renders the same list.
//! - **Every failure is actionable.** A failing check always carries a non-empty
//!   repair action, falling back to the check's own default when the failure has
//!   no more specific advice.

use std::path::PathBuf;
use std::sync::Arc;

use chrono::{SecondsFormat, Utc};
use serde::Serialize;

use crate::core::adb::{
    is_safe_package_name, validate_remote_host, versions_match, Adb, DetectedProtection,
    DevicePlatform, ProcessInfo, ServerStartRequest, ServerState, ServerStatus,
    DEFAULT_SERVER_PATH,
};
use crate::core::storage::{DEFAULT_GADGET_HOST, DEFAULT_GADGET_TARGET};
use crate::core::toolchain::{Abi, ServerRequest, Tool, Toolchain};
use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};

#[cfg(test)]
mod tests;

/// One Pre-flight Check, in report order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckId {
    /// A device is attached, selected, authorized, and online.
    Device,
    /// The device shell is root.
    Root,
    /// The device ABI is readable and supported.
    Abi,
    /// The desktop Frida CLI resolves.
    Cli,
    /// A cached server artifact exists for the CLI version and device ABI.
    ServerBinary,
    /// `frida-server` runs on the device at exactly the CLI version.
    Server,
    /// The target app or process is present.
    Target,
}

impl CheckId {
    /// Every check, in the order a report lists them.
    pub const ALL: [Self; 7] = [
        Self::Device,
        Self::Root,
        Self::Abi,
        Self::Cli,
        Self::ServerBinary,
        Self::Server,
        Self::Target,
    ];

    /// The stable identifier used on the wire.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::Root => "root",
            Self::Abi => "abi",
            Self::Cli => "cli",
            Self::ServerBinary => "server-binary",
            Self::Server => "server",
            Self::Target => "target",
        }
    }

    /// The user-facing name of the check.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Device => "Device and ADB authorization",
            Self::Root => "Root access",
            Self::Abi => "Device ABI",
            Self::Cli => "Frida CLI",
            Self::ServerBinary => "Server for this ABI",
            Self::Server => "frida-server state and version",
            Self::Target => "Target app or process",
        }
    }

    /// The repair advice used when a failure has nothing more specific.
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::Device => "Connect the device, enable USB debugging, and allow this computer",
            Self::Root => {
                "Grant superuser access to Shell / ADB shell in Magisk, KernelSU, or APatch"
            }
            Self::Abi => "Check that getprop runs on the device",
            Self::Cli => "Install or repair the Frida CLI in settings",
            Self::ServerBinary => "Fetch the matching single-ABI server",
            Self::Server => "Start or restart frida-server with the matching binary",
            Self::Target => "Check the package / process name, or start the target app",
        }
    }

    /// Reads an identifier back, for a command that carries one from the UI.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|check| check.as_str() == value.trim())
    }
}

/// Whether one check passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The precondition holds.
    Pass,
    /// The precondition does not hold.
    Fail,
}

/// One check's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightCheck {
    /// Which check this is.
    pub id: CheckId,
    /// Its user-facing name; never empty.
    pub label: String,
    /// Pass or fail.
    pub status: CheckStatus,
    /// What was found, in one line.
    pub message: String,
    /// What the user can do about a failure; never empty when [`CheckStatus::Fail`].
    pub action: Option<String>,
}

impl PreflightCheck {
    /// Whether this check failed.
    #[must_use]
    pub fn is_failure(&self) -> bool {
        self.status == CheckStatus::Fail
    }
}

/// One advisory that is not a pass/fail check.
///
/// The seven checks answer "can this run start". An advisory answers "what will
/// surprise you once it has": a host without a UTF-8 Python environment, a
/// device version that differs from the download target, or a packer that hides
/// the classes the script wants to hook. None of them can fail the gate, because
/// each one has a workaround the workbench performs for the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightWarning {
    /// Stable identifier, e.g. `host-encoding`.
    pub id: String,
    /// `info`, `warn`, or `error`.
    pub severity: String,
    /// What was found, in one line.
    pub message: String,
    /// What to do about it.
    pub suggestion: String,
}

impl PreflightWarning {
    /// Builds one advisory.
    fn new(
        id: &str,
        severity: &str,
        message: impl Into<String>,
        suggestion: impl Into<String>,
    ) -> Self {
        Self {
            id: id.to_owned(),
            severity: severity.to_owned(),
            message: message.into(),
            suggestion: suggestion.into(),
        }
    }
}

/// How a script meets its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectionMode {
    /// Attach to a process that is already running.
    Attach,
    /// Spawn the application fresh and inject during startup.
    Spawn,
}

impl InjectionMode {
    /// Reads a mode from the wire, defaulting to attach.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        if value.trim().eq_ignore_ascii_case("spawn") {
            Self::Spawn
        } else {
            Self::Attach
        }
    }
}

/// What a target selector names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// A process id.
    Pid,
    /// An installed application package.
    Package,
    /// A process name.
    Name,
}

impl TargetKind {
    /// Reads a kind from the wire, defaulting to a process name.
    #[must_use]
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "pid" => Self::Pid,
            "package" => Self::Package,
            _ => Self::Name,
        }
    }
}

/// The app or process a run would inject into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// How `value` should be interpreted.
    pub kind: TargetKind,
    /// The pid, package, or process name itself.
    pub value: String,
}

impl Target {
    /// Builds a target selector.
    #[must_use]
    pub fn new(kind: TargetKind, value: impl Into<String>) -> Self {
        Self {
            kind,
            value: value.into(),
        }
    }

    /// Whether `process` is the target this selector names.
    #[must_use]
    pub fn matches(&self, process: &ProcessInfo) -> bool {
        let value = self.value.trim();

        match self.kind {
            TargetKind::Pid => value.parse::<u32>().is_ok_and(|pid| pid == process.pid),
            TargetKind::Package => {
                process.package.as_deref() == Some(value)
                    || process.name == value
                    || process.name.starts_with(&format!("{value}:"))
            }
            TargetKind::Name => process.name == value || process.package.as_deref() == Some(value),
        }
    }
}

/// Everything a run needs to know about the intended injection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightContext {
    /// Device the run targets; empty when the user has not picked one.
    pub serial: String,
    /// Attach or spawn.
    pub mode: InjectionMode,
    /// The app or process the run would attach to.
    pub target: Option<Target>,
    /// Remote path of the server binary; `None` uses the default.
    pub server_path: Option<String>,
    /// Published SHA-256 of the single-ABI server asset, when the caller has it.
    ///
    /// `None` fails closed: the cache reuses a verified artifact but never
    /// installs one it cannot check.
    pub server_digest: Option<String>,
    /// Version the default download target names, when the caller knows it.
    ///
    /// A host whose CLI is 16.5.9 while the pinned asset is 17.0.0 is a working
    /// setup, not a failure: the device server matches the CLI, and only the
    /// download default is behind. That is an advisory, so it travels here rather
    /// than as an eighth check.
    pub target_version: Option<String>,
    /// Remote `frida-server` endpoint; `Some` selects remote mode.
    ///
    /// A remote run has no `adb` channel at all, so the checks that need one
    /// (device authorization, root, ABI, the cached artifact) become statements
    /// about the endpoint instead of probes.
    pub remote_host: Option<String>,
    /// Bearer token the remote server requires.
    ///
    /// A secret: it is passed to `frida-ps` and never appears in a report, a log
    /// line, or an error detail.
    pub token: Option<String>,
    /// Whether the endpoint is a `frida-gadget` embedded in the app.
    ///
    /// A gadget needs no `adb`, no root, and no `frida-server` binary, so five of
    /// the seven checks become statements about the gadget instead of probes.
    pub is_gadget: bool,
    /// OS family of the device, when the caller already knows it.
    ///
    /// A USB iPhone has no `adb` channel; with this set the run skips every
    /// Android probe instead of failing them one by one. `None` falls back to
    /// what the last device scan cached in [`Adb::is_ios_serial`].
    pub platform: Option<DevicePlatform>,
}

impl PreflightContext {
    /// A context for `serial`, attaching to no target yet.
    #[must_use]
    pub fn new(serial: impl Into<String>) -> Self {
        Self {
            serial: serial.into(),
            mode: InjectionMode::Attach,
            target: None,
            server_path: None,
            server_digest: None,
            target_version: None,
            remote_host: None,
            token: None,
            is_gadget: false,
            platform: None,
        }
    }

    /// Sets the injection mode.
    #[must_use]
    pub fn with_mode(mut self, mode: InjectionMode) -> Self {
        self.mode = mode;
        self
    }

    /// Sets the target.
    #[must_use]
    pub fn with_target(mut self, target: Target) -> Self {
        self.target = Some(target);
        self
    }

    /// Sets the remote server path.
    #[must_use]
    pub fn with_server_path(mut self, path: impl Into<String>) -> Self {
        self.server_path = Some(path.into());
        self
    }

    /// Supplies the published digest of the server asset.
    #[must_use]
    pub fn with_server_digest(mut self, digest: impl Into<String>) -> Self {
        self.server_digest = Some(digest.into());
        self
    }

    /// Supplies the version the default download target names.
    #[must_use]
    pub fn with_target_version(mut self, version: impl Into<String>) -> Self {
        let version = version.into();
        self.target_version = Some(version);
        self
    }

    /// Targets a remote `frida-server` instead of a USB device.
    #[must_use]
    pub fn with_remote_host(mut self, host: impl Into<String>) -> Self {
        self.remote_host = Some(host.into());
        self
    }

    /// Supplies the bearer token the remote server requires.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// Targets a `frida-gadget` endpoint instead of a `frida-server`.
    #[must_use]
    pub fn with_gadget(mut self, is_gadget: bool) -> Self {
        self.is_gadget = is_gadget;
        self
    }

    /// States which OS family the device belongs to.
    #[must_use]
    pub fn with_platform(mut self, platform: DevicePlatform) -> Self {
        self.platform = Some(platform);
        self
    }
}

/// The outcome of one run: seven checks plus the facts they established.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightReport {
    /// Whether every check passed.
    pub ready: bool,
    /// The device the report is about.
    pub device_serial: String,
    /// Device ABI, when it could be read.
    pub abi: Option<String>,
    /// Desktop CLI version, when the CLI resolved.
    pub cli_version: Option<String>,
    /// Version the device server reported, when one is running.
    pub server_version: Option<String>,
    /// Remote path of the server binary, when one was found.
    pub server_path: Option<String>,
    /// Whether the target was found.
    pub target_available: bool,
    /// RFC 3339 timestamp of the run.
    pub checked_at: String,
    /// Every check, in [`CheckId::ALL`] order.
    pub checks: Vec<PreflightCheck>,
    /// Advisories that cannot fail the gate but change what a run should expect.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<PreflightWarning>,
    /// Packers and anti-analysis products the target APK ships.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protections: Vec<DetectedProtection>,
}

impl PreflightReport {
    /// Starts an empty report for `serial`.
    fn begin(serial: &str) -> Self {
        Self {
            ready: false,
            device_serial: serial.trim().to_owned(),
            abi: None,
            cli_version: None,
            server_version: None,
            server_path: None,
            target_available: false,
            checked_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            checks: Vec::with_capacity(CheckId::ALL.len()),
            warnings: Vec::new(),
            protections: Vec::new(),
        }
    }

    /// Appends one check's outcome.
    fn push(&mut self, id: CheckId, outcome: CheckOutcome) {
        let action = match (outcome.status, outcome.action) {
            (CheckStatus::Pass, _) => None,
            (CheckStatus::Fail, Some(action)) if !action.trim().is_empty() => Some(action),
            // The invariant, enforced rather than assumed: no failing check can
            // reach the UI without something to do about it.
            (CheckStatus::Fail, _) => Some(id.action().to_owned()),
        };

        self.checks.push(PreflightCheck {
            id,
            label: id.label().to_owned(),
            status: outcome.status,
            message: outcome.message,
            action,
        });
    }

    /// Reports every remaining check as not run, because the device is gone.
    fn skip_remaining(&mut self) {
        for id in CheckId::ALL {
            if self.checks.iter().any(|check| check.id == id) {
                continue;
            }
            self.push(
                id,
                CheckOutcome::fail(
                    "Not checked: the device is unavailable",
                    "Fix the device connection and authorization first",
                ),
            );
        }
    }

    /// Computes `ready` and returns the report.
    fn finish(mut self) -> Self {
        self.ready = self.checks.len() == CheckId::ALL.len()
            && self
                .checks
                .iter()
                .all(|check| check.status == CheckStatus::Pass);
        self
    }

    /// The check with `id`, when the report holds one.
    #[must_use]
    pub fn check(&self, id: CheckId) -> Option<&PreflightCheck> {
        self.checks.iter().find(|check| check.id == id)
    }

    /// Whether `id` failed (or was skipped).
    #[must_use]
    pub fn failed(&self, id: CheckId) -> bool {
        self.check(id).map_or(true, PreflightCheck::is_failure)
    }

    /// Every failing check, in report order.
    #[must_use]
    pub fn failures(&self) -> Vec<&PreflightCheck> {
        self.checks
            .iter()
            .filter(|check| check.is_failure())
            .collect()
    }
}

/// The seven checks, run against one device.
pub struct Preflight {
    adb: Arc<Adb>,
    toolchain: Arc<Toolchain>,
}

impl Preflight {
    /// Builds the engine from the transport and the toolchain it resolves through.
    ///
    /// Both are shared handles: the transport already reads the same toolchain,
    /// so a caller builds one of each and passes them in.
    #[must_use]
    pub fn new(adb: Arc<Adb>, toolchain: Arc<Toolchain>) -> Self {
        Self { adb, toolchain }
    }

    /// Runs every check, in order, and returns the report.
    ///
    /// The run never changes the device. When the first check fails, the
    /// remaining six are reported as not run: a downstream check that would
    /// only restate "no device" wastes a timeout each and tells the user
    /// nothing new.
    pub async fn run(&self, ctx: &PreflightContext) -> PreflightReport {
        if ctx.is_gadget {
            return self.run_gadget(ctx).await;
        }

        if ctx.remote_host.is_some() {
            return self.run_remote(ctx).await;
        }

        if self.is_usb_ios(ctx) {
            return self.run_usb_ios(ctx).await;
        }

        let mut report = PreflightReport::begin(&ctx.serial);

        let device = self.check_device(ctx).await;
        let device_failed = device.is_failure();
        report.push(CheckId::Device, device);

        if device_failed {
            report.skip_remaining();
            return report.finish();
        }

        let root = self.check_root(ctx).await;
        report.push(CheckId::Root, root);

        let abi = self.check_abi(ctx).await;
        report.abi = abi.value.clone();
        report.push(CheckId::Abi, abi);

        let cli = self.check_cli().await;
        report.cli_version = cli.value.clone();
        report.push(CheckId::Cli, cli);

        let server = self.check_server(ctx, &mut report).await;
        let binary = self
            .check_server_binary(
                report.abi.as_deref(),
                report.cli_version.as_deref(),
                !server.is_failure(),
                report.server_path.as_deref(),
            )
            .await;
        report.push(CheckId::ServerBinary, binary);
        report.push(CheckId::Server, server);

        let target = self.check_target(ctx).await;
        report.target_available = !target.is_failure();
        report.push(CheckId::Target, target);

        self.add_advisories(ctx, &mut report).await;

        report.finish()
    }

    /// Runs the same seven checks against a `frida-gadget` endpoint.
    ///
    /// A gadget is the one transport that needs nothing installed on the device:
    /// it is already inside the app, it is compiled for the app's own ABI, and it
    /// needs no root and no `frida-server` binary. So four checks become
    /// statements of that fact rather than probes, and only the CLI, the endpoint,
    /// and the target are actually asked anything.
    async fn run_gadget(&self, ctx: &PreflightContext) -> PreflightReport {
        let mut report = PreflightReport::begin(&ctx.serial);
        let requested = ctx.remote_host.as_deref().unwrap_or(DEFAULT_GADGET_HOST);

        let host = match validate_remote_host(requested) {
            Ok(host) => {
                if report.device_serial.is_empty() {
                    report.device_serial = format!("gadget:{host}");
                }
                report.push(
                    CheckId::Device,
                    CheckOutcome::pass(format!("Frida Gadget at {host} · no adb device needed")),
                );
                host
            }
            Err(error) => {
                report.push(
                    CheckId::Device,
                    CheckOutcome::fail(
                        error.message,
                        "Enter the host:port the gadget listens on (default 127.0.0.1:27042)",
                    ),
                );
                report.skip_remaining();
                return report.finish();
            }
        };

        report.push(
            CheckId::Root,
            CheckOutcome::pass("Not required: a Gadget runs inside the app's own process"),
        );
        report.push(
            CheckId::Abi,
            CheckOutcome::pass("Not applicable: a Gadget is built for the app's own ABI"),
        );

        let cli = self.check_cli().await;
        report.cli_version = cli.value.clone();
        report.push(CheckId::Cli, cli);

        report.push(
            CheckId::ServerBinary,
            CheckOutcome::pass("Not required: a Gadget needs no frida-server binary"),
        );

        let server = self.check_gadget_server(&host, ctx, &mut report).await;
        report.push(CheckId::Server, server);

        let target = self.check_gadget_target(ctx).await;
        report.target_available = !target.is_failure();
        report.push(CheckId::Target, target);

        // The device probes behind the other advisories need an `adb` channel or
        // an APK; only the host encoding one applies to a gadget.
        if let Some(warning) = self.host_encoding_warning() {
            report.warnings.push(warning);
        }

        report.finish()
    }

    /// Check 6 for a gadget: does the app answer at the CLI's Frida generation?
    async fn check_gadget_server(
        &self,
        host: &str,
        ctx: &PreflightContext,
        report: &mut PreflightReport,
    ) -> CheckOutcome {
        let status = match self
            .adb
            .gadget_server_status(host, ctx.token.as_deref())
            .await
        {
            Ok(status) => status,
            Err(error) => return CheckOutcome::fail(error.message, CheckId::Server.action()),
        };

        if status.state == ServerState::Mismatch {
            report.server_path = status.path.clone();
            return CheckOutcome::fail(
                status.error.unwrap_or_else(|| {
                    "The Gadget answered with a different Frida major version".to_owned()
                }),
                open_toolchain_action(),
            );
        }

        server_outcome(status, report.cli_version.clone(), report)
    }

    /// Check 7 for a gadget: is the app running with the gadget loaded?
    async fn check_gadget_target(&self, ctx: &PreflightContext) -> CheckOutcome {
        if ctx.mode == InjectionMode::Spawn {
            return CheckOutcome::fail(
                "Frida Gadget cannot spawn: the gadget already lives inside a running app",
                spawn_to_attach_action(DEFAULT_GADGET_TARGET),
            );
        }

        let target = ctx
            .target
            .as_ref()
            .map(|target| target.value.trim())
            .filter(|value| !value.is_empty())
            .unwrap_or(DEFAULT_GADGET_TARGET);

        let host = ctx.remote_host.as_deref().unwrap_or(DEFAULT_GADGET_HOST);
        match self
            .adb
            .frida_processes(None, Some(host), ctx.token.as_deref())
            .await
        {
            Ok(processes) => {
                let wanted = Target::new(TargetKind::Name, target);
                match processes.iter().find(|process| wanted.matches(process)) {
                    Some(process) => CheckOutcome::pass(format!(
                        "Running: {} (PID {})",
                        process.name, process.pid
                    )),
                    None => CheckOutcome::fail(
                        format!("No process at the gadget matches {target}"),
                        "Start the app that embeds the gadget, then run the checks again",
                    ),
                }
            }
            Err(error) => CheckOutcome::fail(error.message, CheckId::Target.action()),
        }
    }

    /// Whether this run targets a USB iOS device rather than an Android one.
    fn is_usb_ios(&self, ctx: &PreflightContext) -> bool {
        ctx.platform == Some(DevicePlatform::Ios) || self.adb.is_ios_serial(&ctx.serial)
    }

    /// Runs the same seven checks against a jailbroken USB iOS device.
    ///
    /// There is no `adb` channel, so `root`, `abi`, and `server-binary` are
    /// statements about the device rather than probes: the LaunchDaemon already
    /// runs as root, Frida's USB transport picks the architecture, and there is no
    /// artifact to push. `server` and `target` are answered by `frida-ps` over the
    /// same USB transport, which needs nothing installed on the host beyond Frida.
    async fn run_usb_ios(&self, ctx: &PreflightContext) -> PreflightReport {
        let mut report = PreflightReport::begin(&ctx.serial);
        let serial = ctx.serial.trim();

        if serial.is_empty() {
            report.push(
                CheckId::Device,
                CheckOutcome::fail(
                    "No USB iOS device is selected",
                    "Select the device in the device switcher",
                ),
            );
            report.skip_remaining();
            return report.finish();
        }

        report.push(
            CheckId::Device,
            CheckOutcome::pass(format!(
                "USB iOS device {serial} · Frida's own USB transport"
            )),
        );
        report.push(
            CheckId::Root,
            CheckOutcome::pass(
                "Not required: a jailbroken iOS frida-server runs as a LaunchDaemon",
            ),
        );
        report.push(
            CheckId::Abi,
            CheckOutcome::pass("Not applicable: Frida's USB transport selects the architecture"),
        );

        let cli = self.check_cli().await;
        report.cli_version = cli.value.clone();
        report.push(CheckId::Cli, cli);

        report.push(
            CheckId::ServerBinary,
            CheckOutcome::pass("Not required: the iOS LaunchDaemon runs frida-server"),
        );

        let server = self.check_usb_ios_server(serial, &mut report).await;
        report.push(CheckId::Server, server);

        let target = self.check_usb_ios_target(serial, ctx).await;
        report.target_available = !target.is_failure();
        report.push(CheckId::Target, target);

        if let Some(warning) = self.host_encoding_warning() {
            report.warnings.push(warning);
        }

        report.finish()
    }

    /// Check 6 for a USB iOS device: does its LaunchDaemon answer the CLI?
    async fn check_usb_ios_server(
        &self,
        serial: &str,
        report: &mut PreflightReport,
    ) -> CheckOutcome {
        let status = match self.adb.usb_frida_server_status(serial).await {
            Ok(status) => status,
            Err(error) => return CheckOutcome::fail(error.message, CheckId::Server.action()),
        };

        if status.state == ServerState::Mismatch {
            report.server_path = status.path.clone();
            return CheckOutcome::fail(
                status.error.unwrap_or_else(|| {
                    "The USB device answered with a different Frida major version".to_owned()
                }),
                open_toolchain_action(),
            );
        }

        server_outcome(status, report.cli_version.clone(), report)
    }

    /// Check 7 for a USB iOS device: does `frida-ps` see the target process?
    async fn check_usb_ios_target(&self, serial: &str, ctx: &PreflightContext) -> CheckOutcome {
        if ctx.mode == InjectionMode::Spawn {
            return CheckOutcome::fail(
                "Frida cannot spawn an app over USB on iOS: start it on the device instead",
                "Open the app on the iPhone, then switch to Attach",
            );
        }

        let Some(target) = ctx
            .target
            .as_ref()
            .filter(|target| !target.value.trim().is_empty())
        else {
            return CheckOutcome::fail(
                "No target is selected",
                "Pick a running process, or start the app on the device first",
            );
        };

        match self.adb.frida_processes(Some(serial), None, None).await {
            Ok(processes) => match processes.iter().find(|process| target.matches(process)) {
                Some(process) => {
                    CheckOutcome::pass(format!("Running: {} (PID {})", process.name, process.pid))
                }
                None => CheckOutcome::fail(
                    format!("No running process matches {}", target.value.trim()),
                    "Bring the app to the foreground on the device, or check its name",
                ),
            },
            Err(error) => CheckOutcome::fail(error.message, CheckId::Target.action()),
        }
    }

    /// Runs the same seven checks against a remote `frida-server`.
    ///
    /// The shape of the report is identical — seven checks, in order, with an
    /// action on every failure — because the workbench renders one list. What
    /// changes is where each answer comes from: the four device-side checks state
    /// a fact about the endpoint (there is no `adb` channel to probe), `server`
    /// asks the endpoint directly, and `target` matches the process list the
    /// server itself reports.
    async fn run_remote(&self, ctx: &PreflightContext) -> PreflightReport {
        let mut report = PreflightReport::begin(&ctx.serial);
        let requested = ctx.remote_host.as_deref().unwrap_or_default();

        let host = match validate_remote_host(requested) {
            Ok(host) => {
                if report.device_serial.is_empty() {
                    // The same display key a remote session gets, so the report
                    // header names the endpoint instead of an empty device.
                    report.device_serial = format!("remote:{host}");
                }
                report.push(
                    CheckId::Device,
                    CheckOutcome::pass(format!("Remote frida-server {host}")),
                );
                host
            }
            Err(error) => {
                report.push(
                    CheckId::Device,
                    CheckOutcome::fail(
                        error.message,
                        "Enter the host:port the remote frida-server listens on",
                    ),
                );
                report.skip_remaining();
                return report.finish();
            }
        };

        // No adb transport exists for a remote endpoint: saying "not checked"
        // would claim a gap that does not exist, and probing would silently fall
        // back to a USB device the user did not select.
        report.push(
            CheckId::Root,
            CheckOutcome::pass("Not required: the remote host owns frida-server"),
        );
        report.push(
            CheckId::Abi,
            CheckOutcome::pass("Not applicable: the remote host runs its own binary"),
        );

        let cli = self.check_cli().await;
        report.cli_version = cli.value.clone();
        report.push(CheckId::Cli, cli);

        report.push(
            CheckId::ServerBinary,
            CheckOutcome::pass("Provided by the remote frida-server"),
        );

        let server = self
            .check_remote_server(&host, ctx.token.as_deref(), &mut report)
            .await;
        report.push(CheckId::Server, server);

        let target = self.check_remote_target(ctx, &host).await;
        report.target_available = !target.is_failure();
        report.push(CheckId::Target, target);

        // The device probes behind the other two advisories need an `adb`
        // channel; the host encoding one is about this desktop and still applies.
        if let Some(warning) = self.host_encoding_warning() {
            report.warnings.push(warning);
        }

        report.finish()
    }

    /// Check 6 for a remote endpoint: does its server answer, at the CLI version?
    async fn check_remote_server(
        &self,
        host: &str,
        token: Option<&str>,
        report: &mut PreflightReport,
    ) -> CheckOutcome {
        let cli = report.cli_version.clone();

        let status = match self.adb.remote_server_status(host, token).await {
            Ok(status) => status,
            Err(error) => return CheckOutcome::fail(error.message, CheckId::Server.action()),
        };

        server_outcome(status, cli, report)
    }

    /// Check 7 for a remote endpoint: does the target appear in the server's own
    /// process list?
    async fn check_remote_target(&self, ctx: &PreflightContext, host: &str) -> CheckOutcome {
        let Some(target) = ctx
            .target
            .as_ref()
            .filter(|target| !target.value.trim().is_empty())
        else {
            return CheckOutcome::fail(
                "No target is selected",
                match ctx.mode {
                    InjectionMode::Spawn => "Pick an installed app package",
                    InjectionMode::Attach => "Pick a running process, or start the app first",
                },
            );
        };

        match self
            .adb
            .frida_processes(None, Some(host), ctx.token.as_deref())
            .await
        {
            Ok(processes) => match processes.iter().find(|process| target.matches(process)) {
                Some(process) => CheckOutcome::pass(format!(
                    "Running on the remote host: {} (PID {})",
                    process.name, process.pid
                )),
                None => CheckOutcome::fail(
                    format!(
                        "No process on the remote host matches {}",
                        target.value.trim()
                    ),
                    "Start the target app on the remote host, or check the package / process name",
                ),
            },
            Err(error) => CheckOutcome::fail(error.message, CheckId::Target.action()),
        }
    }

    /// Repairs `check` and returns a fresh report.
    ///
    /// `server-binary` and `server` share one recovery: ensure a verified
    /// single-ABI artifact for the CLI version and the device ABI, push it, and
    /// force-restart the server from it. Every other check needs a human — an
    /// unauthorized device, an unrooted shell, a missing CLI — so its repair is
    /// a re-run that refreshes the report without touching the device.
    ///
    /// # Errors
    ///
    /// The push/launch failure, the artifact failure ([`ErrorCode::ChecksumMismatch`]
    /// when no digest is known and nothing is cached), or
    /// [`ErrorCode::DeviceNotFound`] when no device is selected.
    pub async fn repair(
        &self,
        check: CheckId,
        ctx: &PreflightContext,
    ) -> Result<PreflightReport, AppError> {
        if matches!(check, CheckId::ServerBinary | CheckId::Server) {
            self.install_and_restart(ctx).await?;
        }

        Ok(self.run(ctx).await)
    }

    /// Ensures the single-ABI artifact and restarts the server from it.
    async fn install_and_restart(&self, ctx: &PreflightContext) -> Result<(), AppError> {
        let serial = ctx.serial.trim();
        if serial.is_empty() {
            return Err(AppError::new(
                ErrorCode::DeviceNotFound,
                "No Android device is selected, so there is nothing to repair",
            )
            .with_recovery(RecoveryAction::new(RecoveryKind::Redetect)));
        }

        let abi = self.adb.probe_abi(serial).await?;
        let version = self.cli_version().ok_or_else(|| {
            AppError::new(
                ErrorCode::ToolchainMissing,
                "The Frida CLI did not resolve, so no server version can be matched",
            )
        })?;

        let cached_present = Abi::normalize(&abi)
            .ok()
            .and_then(|normalized| self.toolchain.server().path_for(&version, normalized).ok())
            .is_some_and(|path| path.is_file());

        let has_explicit_digest = ctx
            .server_digest
            .as_deref()
            .is_some_and(|digest| !digest.trim().is_empty());

        // When no local artifact is cached yet and no explicit digest was
        // supplied, reuse a matching-version `frida-server*` binary already on
        // the device (e.g. `/data/local/tmp/frida-server-16`) before trying to
        // download anything.
        if !cached_present && !has_explicit_digest {
            if let Some((matched_path, _)) = self
                .adb
                .find_matching_server_binary(serial, ctx.server_path.as_deref(), &version)
                .await
            {
                self.adb
                    .server_start(
                        ServerStartRequest::new(serial)
                            .with_remote_path(matched_path)
                            .with_force_restart()
                            .with_expected_version(version),
                    )
                    .await?;
                return Ok(());
            }
        }

        let artifact = self.ensure_artifact(&version, &abi, ctx).await?;

        self.adb
            .server_start(
                ServerStartRequest::new(serial)
                    .with_local_path(artifact)
                    .with_remote_path(ctx.server_path.as_deref().unwrap_or(DEFAULT_SERVER_PATH))
                    .with_force_restart()
                    .with_expected_version(version),
            )
            .await?;

        Ok(())
    }

    /// Installs or reuses the verified artifact for `version` and `device_abi`.
    async fn ensure_artifact(
        &self,
        version: &str,
        device_abi: &str,
        ctx: &PreflightContext,
    ) -> Result<PathBuf, AppError> {
        let mut request = ServerRequest::new(version, device_abi, format!("preflight-{version}"));

        if let Some(digest) = ctx
            .server_digest
            .as_deref()
            .map(str::trim)
            .filter(|digest| !digest.is_empty())
        {
            request = request.with_digest(digest);
        }

        // `ensure` is a blocking download behind an injected transport: keeping
        // it off the async worker means a slow mirror cannot stall a session.
        let toolchain = Arc::clone(&self.toolchain);
        let version_owned = version.to_owned();
        let abi_owned = device_abi.to_owned();
        let artifact = tokio::task::spawn_blocking(move || {
            let cache = toolchain.server();
            if request.digest.is_none() {
                if let Ok(abi) = Abi::normalize(&abi_owned) {
                    let is_cached = cache
                        .path_for(&version_owned, abi)
                        .ok()
                        .is_some_and(|path| path.is_file());
                    if !is_cached {
                        if let Some(digest) =
                            cache.lookup_github_release_digest(&version_owned, abi)
                        {
                            request = request.with_digest(digest);
                        }
                    }
                }
            }
            cache.ensure(&request)
        })
        .await
        .map_err(|error| {
            AppError::internal(format!("The server artifact task failed: {error}"))
        })??;

        Ok(artifact.path)
    }

    /// Check 1: is a device attached, authorized, and selected?
    async fn check_device(&self, ctx: &PreflightContext) -> CheckOutcome {
        let serial = ctx.serial.trim();
        if serial.is_empty() {
            return CheckOutcome::fail(
                "No Android device is selected",
                "Select a device in the device switcher",
            );
        }

        let devices = match self.adb.devices().await {
            Ok(devices) => devices,
            Err(error) => {
                return CheckOutcome::fail(
                    error.message,
                    "Connect the device and allow this computer on its USB debugging prompt",
                )
            }
        };

        let Some(device) = devices.iter().find(|device| device.serial == serial) else {
            return CheckOutcome::fail(
                format!("Device {serial} is not attached"),
                "Reconnect the device, or pick another one",
            );
        };

        if !device.is_authorized {
            return CheckOutcome::fail(
                format!(
                    "Device {serial} reports state {} and has not authorized this computer",
                    device.state
                ),
                "Allow this computer on the device's USB debugging prompt",
            );
        }

        CheckOutcome::pass(format!("{serial} · {}", device.label()))
    }

    /// Check 2: does the device shell have root?
    async fn check_root(&self, ctx: &PreflightContext) -> CheckOutcome {
        match self.adb.probe_root(ctx.serial.trim()).await {
            Err(error) => CheckOutcome::fail(error.message, CheckId::Root.action()),
            Ok(probe) if probe.rooted => CheckOutcome::pass(if probe.identity.is_empty() {
                "uid=0(root)".to_owned()
            } else {
                probe.identity
            }),
            Ok(probe) => CheckOutcome::fail(
                format!("The shell is not root ({})", probe.identity),
                CheckId::Root.action(),
            ),
        }
    }

    /// Check 3: can the device ABI be read?
    async fn check_abi(&self, ctx: &PreflightContext) -> CheckOutcome {
        match self.adb.probe_abi(ctx.serial.trim()).await {
            Ok(abi) => CheckOutcome::pass_with(abi.clone(), abi),
            Err(error) => CheckOutcome::fail(error.message, CheckId::Abi.action()),
        }
    }

    /// Check 4: does the desktop CLI resolve?
    async fn check_cli(&self) -> CheckOutcome {
        match self.toolchain.resolve(Tool::Frida) {
            Ok(binding) => {
                let version = binding.version.to_string();
                CheckOutcome::pass_with(format!("{version} · {}", binding.source.label()), version)
            }
            Err(error) => CheckOutcome::fail(error.message, CheckId::Cli.action()),
        }
    }

    /// Check 5: is there a server artifact for this CLI version and ABI?
    ///
    /// A read-only check: it looks at the cache and neither downloads nor
    /// re-hashes. The digest is re-verified by `ServerCache::ensure` when the
    /// artifact is actually pushed, so an unverified file never reaches a device.
    async fn check_server_binary(
        &self,
        abi: Option<&str>,
        cli: Option<&str>,
        server_running_match: bool,
        running_server_path: Option<&str>,
    ) -> CheckOutcome {
        let Some(device_abi) = abi else {
            return CheckOutcome::fail(
                "The device ABI is unknown, so no server artifact can be selected",
                "Fix the device ABI check first",
            );
        };

        let abi = match Abi::normalize(device_abi) {
            Ok(abi) => abi,
            Err(_) => {
                return CheckOutcome::fail(
                    format!("Frida publishes no server for {device_abi}"),
                    "Use a device with a supported ABI (arm64-v8a, armeabi-v7a, x86, x86_64)",
                )
            }
        };

        let Some(version) = cli.filter(|version| !version.trim().is_empty()) else {
            return CheckOutcome::fail(
                "The Frida CLI version is unknown, so no server artifact can be matched",
                "Fix the Frida CLI check first",
            );
        };

        match self.toolchain.server().path_for(version, abi) {
            Err(error) => CheckOutcome::fail(error.message, CheckId::ServerBinary.action()),
            Ok(path) if path.is_file() => {
                CheckOutcome::pass_with(path.display().to_string(), path.display().to_string())
            }
            Ok(_) if server_running_match => {
                let remote = running_server_path.unwrap_or(DEFAULT_SERVER_PATH);
                CheckOutcome::pass_with(format!("On device: {remote}"), remote.to_owned())
            }
            Ok(_) => CheckOutcome::fail(
                format!("No Frida {version} server for {} is cached", abi.as_str()),
                CheckId::ServerBinary.action(),
            ),
        }
    }

    /// Check 6: is the server running that exact CLI version?
    async fn check_server(
        &self,
        ctx: &PreflightContext,
        report: &mut PreflightReport,
    ) -> CheckOutcome {
        let status = match self
            .adb
            .server_status(ctx.serial.trim(), ctx.server_path.as_deref())
            .await
        {
            Ok(status) => status,
            Err(error) => return CheckOutcome::fail(error.message, CheckId::Server.action()),
        };

        server_outcome(status, report.cli_version.clone(), report)
    }

    /// Check 7: is the target present for the selected mode?
    async fn check_target(&self, ctx: &PreflightContext) -> CheckOutcome {
        let Some(target) = ctx
            .target
            .as_ref()
            .filter(|target| !target.value.trim().is_empty())
        else {
            return CheckOutcome::fail(
                "No target is selected",
                match ctx.mode {
                    InjectionMode::Spawn => "Pick an installed app package",
                    InjectionMode::Attach => "Pick a running process, or start the app first",
                },
            );
        };

        match ctx.mode {
            InjectionMode::Spawn => {
                match self
                    .adb
                    .package_installed(ctx.serial.trim(), target.value.trim())
                    .await
                {
                    Ok(true) => {
                        CheckOutcome::pass(format!("Package {} is installed", target.value.trim()))
                    }
                    Ok(false) => CheckOutcome::fail(
                        format!("Package {} is not installed", target.value.trim()),
                        "Pick an installed app, or fix the package name",
                    ),
                    Err(error) => CheckOutcome::fail(error.message, CheckId::Target.action()),
                }
            }
            InjectionMode::Attach => {
                let processes = match self.adb.processes(ctx.serial.trim()).await {
                    Ok(processes) => processes,
                    Err(error) => {
                        return CheckOutcome::fail(error.message, CheckId::Target.action())
                    }
                };

                match processes.iter().find(|process| target.matches(process)) {
                    Some(process) => CheckOutcome::pass(format!(
                        "Running: {} (PID {})",
                        process.name, process.pid
                    )),
                    None => CheckOutcome::fail(
                        format!("No running process matches {}", target.value.trim()),
                        "Start the target app, or check the package / process name",
                    ),
                }
            }
        }
    }

    /// Records the advisories that cannot fail the gate.
    ///
    /// Three sources, three questions: can this host print a Chinese log line,
    /// does the device version differ from the download default, and does the
    /// target ship a packer that hides the classes the script wants.
    async fn add_advisories(&self, ctx: &PreflightContext, report: &mut PreflightReport) {
        if let Some(warning) = self.host_encoding_warning() {
            report.warnings.push(warning);
        }

        if let Some(warning) = target_version_warning(
            ctx,
            report.cli_version.as_deref(),
            report.server_version.as_deref(),
        ) {
            report.warnings.push(warning);
        }

        // A device that is not reachable cannot be introspected; the packaging
        // advisory is the one probe that needs the device to answer.
        if !report.failed(CheckId::Device) {
            self.add_protection_advisory(ctx, report).await;
        }
    }

    /// Whether this host can print non-ASCII text through Python.
    ///
    /// Windows consoles default to cp936/cp1252, and Python 3.7+ only switches to
    /// UTF-8 with `PYTHONIOENCODING` or `PYTHONUTF8`. Managed sessions set both,
    /// so the advisory is informational: it explains why a manual `frida` run
    /// fails on the same script.
    fn host_encoding_warning(&self) -> Option<PreflightWarning> {
        let platform = self.toolchain.platform();
        let encoding = platform.env_var("PYTHONIOENCODING").unwrap_or_default();
        let utf8_mode = platform.env_var("PYTHONUTF8").unwrap_or_default();

        let lowered = encoding.to_ascii_lowercase();
        let encoding_is_utf8 = lowered.contains("utf-8") || lowered.contains("utf8");
        let mode_is_utf8 = matches!(utf8_mode.trim(), "1" | "true" | "yes" | "on");

        if encoding_is_utf8 || mode_is_utf8 {
            return None;
        }

        Some(PreflightWarning::new(
            "host-encoding",
            "info",
            "This host has no UTF-8 Python environment configured, so a manual `frida` run can fail on non-ASCII output",
            "Sessions started here already set PYTHONIOENCODING=utf-8 and PYTHONUTF8=1; set the same two variables before running `frida` by hand",
        ))
    }

    /// Whether the target APK ships a packer or an anti-analysis library.
    async fn add_protection_advisory(&self, ctx: &PreflightContext, report: &mut PreflightReport) {
        let Some(target) = ctx.target.as_ref() else {
            return;
        };

        if target.kind != TargetKind::Package || !is_safe_package_name(&target.value) {
            return;
        }

        let Ok(protection_report) = self
            .adb
            .inspect_apk_protections(ctx.serial.trim(), target.value.trim())
            .await
        else {
            return;
        };

        if protection_report.is_clean() {
            return;
        }

        let suggestion = protection_report
            .protections
            .iter()
            .map(|protection| protection.hook_advice.clone())
            .next()
            .unwrap_or_else(|| "Hook after the app's own loader has run".to_owned());

        report.warnings.push(PreflightWarning::new(
            "packer-antidebug",
            "warn",
            protection_report.summary.clone(),
            suggestion,
        ));
        report.protections = protection_report.protections;
    }

    /// The version the resolved desktop CLI reports.
    fn cli_version(&self) -> Option<String> {
        self.toolchain
            .resolve(Tool::Frida)
            .ok()
            .map(|binding| binding.version.to_string())
    }
}

/// The action a Frida major-version mismatch calls for.
///
/// Built from [`RecoveryKind::OpenSettings`] so the wording the workbench shows
/// and the recovery kind the rest of the product uses cannot drift apart.
fn open_toolchain_action() -> String {
    let action = RecoveryAction::new(RecoveryKind::OpenSettings).with_target("toolchain");

    format!(
        "{} and install the frida-server build that matches the desktop Frida CLI",
        action.label
    )
}

/// The action a refused spawn calls for, naming the target to attach to instead.
fn spawn_to_attach_action(target: &str) -> String {
    let action = RecoveryAction::new(RecoveryKind::AttachInstead).with_target(target);

    format!("{} to {target}", action.label)
}

/// The advisory a version drift between the CLI and the download default earns.
///
/// Not a failure: the device server matches the CLI, which is what a run needs.
/// The download default only decides what a *future* install fetches.
fn target_version_warning(
    ctx: &PreflightContext,
    cli_version: Option<&str>,
    server_version: Option<&str>,
) -> Option<PreflightWarning> {
    let pinned = ctx
        .target_version
        .as_deref()
        .map(str::trim)
        .filter(|version| !version.is_empty())?;
    let cli = cli_version.map(str::trim).filter(|cli| !cli.is_empty())?;

    if versions_match(cli, pinned) {
        return None;
    }

    let device = server_version
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .map_or_else(
            || "the device server".to_owned(),
            |server| format!("the device server {server}"),
        );

    Some(PreflightWarning::new(
        "target-version-drift",
        "info",
        format!(
            "The desktop CLI is {cli} and {device}; the default download target is {pinned}"
        ),
        format!(
            "Nothing to fix for this run: the CLI and the server must match, and they do. Pin {pinned} only when fetching a new server artifact"
        ),
    ))
}

/// Check 6 for any transport: folds a server status into one check outcome.
///
/// USB and remote runs share this so "running at the CLI version", "running at a
/// different version", and "not running" cannot drift apart between them.
fn server_outcome(
    status: ServerStatus,
    cli_fallback: Option<String>,
    report: &mut PreflightReport,
) -> CheckOutcome {
    report.server_path = status.path.clone();
    report.server_version = status.server_version.clone();

    let cli = status.cli_version.clone().or(cli_fallback);

    match status.state {
        ServerState::Running => {
            let server = status.server_version.clone().unwrap_or_default();

            let Some(cli) = cli.filter(|cli| !cli.trim().is_empty()) else {
                // "Running" is not "ready": with no CLI version there is no
                // equality to check, and assuming it holds would let an
                // unverifiable pair through the gate. `ServerStatus::is_ready`
                // answers the same way, for the same reason.
                return CheckOutcome::fail(
                    "frida-server is running, but the desktop CLI version is unknown, so the version match cannot be verified",
                    CheckId::Cli.action(),
                );
            };

            if !versions_match(&cli, &server) {
                return CheckOutcome::fail(
                    format!("The desktop CLI is {cli} but the server is {server}"),
                    CheckId::Server.action(),
                );
            }

            CheckOutcome::pass(format!("{server} · PID {}", status.pid.unwrap_or_default()))
        }
        ServerState::Mismatch => CheckOutcome::fail(
            status
                .error
                .unwrap_or_else(|| "frida-server does not match the desktop CLI".to_owned()),
            CheckId::Server.action(),
        ),
        ServerState::Stopped => CheckOutcome::fail(
            status
                .error
                .unwrap_or_else(|| "frida-server is not running".to_owned()),
            CheckId::Server.action(),
        ),
        ServerState::Degraded | ServerState::Unavailable => CheckOutcome::fail(
            status
                .error
                .unwrap_or_else(|| "The frida-server state could not be determined".to_owned()),
            CheckId::Server.action(),
        ),
    }
}

/// One check's result before it is folded into a report.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckOutcome {
    status: CheckStatus,
    message: String,
    action: Option<String>,
    value: Option<String>,
}

impl CheckOutcome {
    /// A passing check.
    fn pass(message: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Pass,
            message: message.into(),
            action: None,
            value: None,
        }
    }

    /// A passing check that also established a fact the later checks reuse.
    fn pass_with(message: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            value: Some(value.into()),
            ..Self::pass(message)
        }
    }

    /// A failing check, with the action that addresses it.
    fn fail(message: impl Into<String>, action: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Fail,
            message: message.into(),
            action: Some(action.into()),
            value: None,
        }
    }

    /// Whether this check failed.
    fn is_failure(&self) -> bool {
        self.status == CheckStatus::Fail
    }
}
