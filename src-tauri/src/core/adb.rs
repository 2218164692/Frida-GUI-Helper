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

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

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

/// Lines of the crash buffer one evidence read keeps.
pub const MAX_CRASH_LOG_LINES: usize = 80;

/// Rows of `ps -A` output at or below which the shell is probably restricted.
///
/// A header plus one row is what a locked-down build prints; two rows is the
/// tolerance for a device that really only has `init` and one daemon. Above it,
/// the ADB list is trusted and the Frida server is not asked.
const RESTRICTED_PS_ROWS: usize = 2;

/// Lines of the runtime crash buffer one evidence read keeps.
pub const MAX_RUNTIME_LOG_LINES: usize = 120;

/// Lines of the dropbox report one evidence read keeps.
pub const MAX_DROPBOX_LINES: usize = 60;

/// Lines one app crash log file may contribute.
pub const MAX_APP_CRASH_LINES: usize = 80;

/// App crash files one evidence read inspects, newest first.
pub const MAX_APP_CRASH_FILES: usize = 2;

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

/// Host tool that can enumerate devices without `adb`.
const FRIDA_LS_DEVICES: &str = "frida-ls-devices";

/// Path a USB iOS `frida-server` is reported under.
///
/// A jailbroken device runs the server as a LaunchDaemon, so there is no file
/// path to inspect and no `adb` to inspect it with; the marker identifies the
/// transport that answered instead.
const USB_IOS_SERVER_PATH: &str = "usb-frida://ios";

/// Short deadline for best-effort `frida-ls-devices` scans during `devices()`.
///
/// On Windows hosts with Frida 17 and no active `usbmuxd` daemon,
/// `frida-ls-devices` can block for 30+ seconds inside `enumerate_devices()`.
/// A local USB scan answers in well under a second when a device is present, so
/// capping it keeps cold startup snappy without dropping real USB iPhones.
const FRIDA_LS_DEVICES_TIMEOUT: Duration = Duration::from_secs(3);

/// Fast remote process probe using the sibling Python's `add_remote_device()`.
///
/// `frida-ps -H <host>` calls `DeviceManager.enumerate_devices()`, which blocks
/// for ~30 seconds on Windows Frida 17. Connecting directly to the remote
/// endpoint skips device discovery and answers in under a second.
const PY_REMOTE_PROCESSES: &str = r#"import os, sys, frida
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
host = os.environ["FG_REMOTE_HOST"]
token = os.environ.get("FG_REMOTE_TOKEN", "").strip()
kw = {"token": token} if token else {}
dev = frida.get_device_manager().add_remote_device(host, **kw)
print("PID  Name")
print("---  ----")
for p in dev.enumerate_processes():
    print(f"{p.pid}  {p.name}")
"#;

/// Fast remote application probe using the sibling Python's `add_remote_device()`.
const PY_REMOTE_APPS: &str = r#"import os, sys, frida
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
host = os.environ["FG_REMOTE_HOST"]
token = os.environ.get("FG_REMOTE_TOKEN", "").strip()
kw = {"token": token} if token else {}
dev = frida.get_device_manager().add_remote_device(host, **kw)
print("PID  Name  Identifier")
print("---  ----  ----------")
try:
    apps = dev.enumerate_applications(scope="minimal")
except TypeError:
    apps = dev.enumerate_applications()
for a in apps:
    pid = a.pid if getattr(a, "pid", 0) else "-"
    name = (getattr(a, "name", "") or a.identifier).replace("\r", " ").replace("\n", " ")
    print(f"{pid}  {name}  {a.identifier}")
"#;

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

/// Which OS a transport speaks, so one workbench can drive both families.
///
/// Android is the default because every pre-2.0.2 code path, parser, and test
/// assumed it: a device whose platform was never probed keeps behaving exactly
/// as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevicePlatform {
    /// An Android device driven through `adb`.
    #[default]
    Android,
    /// A USB iOS device driven by Frida's own transport, with no `adb` at all.
    Ios,
}

/// One transport reported by `adb devices -l` or `frida-ls-devices`.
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
    /// Which OS family the transport speaks.
    #[serde(default)]
    pub platform: DevicePlatform,
    /// OS version string the transport reported, e.g. `iOS 16.5.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
}

impl Device {
    /// The most human label the device offered, for a picker row.
    #[must_use]
    pub fn label(&self) -> &str {
        self.model
            .as_deref()
            .or(self.product.as_deref())
            .unwrap_or(match self.platform {
                DevicePlatform::Android => "Android device",
                DevicePlatform::Ios => "iOS device",
            })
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

/// One crash artifact the device can still hand over after a failure.
///
/// Collected after the crash, never before: a native crash leaves the target
/// process gone, and the only remaining witnesses are the device buffers and the
/// app's own crash directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CrashEvidence {
    /// Device the evidence came from.
    pub serial: String,
    /// Package the evidence is about, when the caller named one.
    pub package: Option<String>,
    /// RFC 3339 timestamp of the collection.
    pub collected_at: String,
    /// Lines of `logcat -b crash`, tail first.
    pub crash_logcat: Vec<String>,
    /// Lines of the `AndroidRuntime` / `DEBUG` / `libc` runtime buffer.
    pub runtime_logcat: Vec<String>,
    /// Lines of the system dropbox crash report, when the device allows it.
    pub dropbox: Vec<String>,
    /// Files the app itself wrote under its private directory.
    pub app_crash_logs: Vec<AppCrashFile>,
    /// One sentence describing what was found.
    pub summary: String,
}

impl CrashEvidence {
    /// Whether any source produced a line.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.crash_logcat.is_empty()
            && self.runtime_logcat.is_empty()
            && self.dropbox.is_empty()
            && self.app_crash_logs.is_empty()
    }
}

/// One crash log file read out of an app's private directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppCrashFile {
    /// Device path the lines came from.
    pub path: String,
    /// The first [`MAX_APP_CRASH_LINES`] lines of the file.
    pub lines: Vec<String>,
}

/// One packer or anti-analysis product found in an installed APK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedProtection {
    /// Product name, e.g. `360 Jiagu`.
    pub vendor: String,
    /// What it does: `packer`, `dex-protector`, `anti-debug`, or `anti-tamper`.
    pub category: String,
    /// The APK entries that matched, in detection order, at most a handful.
    pub indicators: Vec<String>,
    /// `low`, `medium`, or `high`: how likely a naive hook fails.
    pub risk_level: String,
    /// What actually works against this product.
    pub hook_advice: String,
}

/// The packer and anti-debug survey of one installed APK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApkProtectionReport {
    /// Device the APK was inspected on.
    pub serial: String,
    /// Package that was inspected.
    pub package: String,
    /// Every APK path `pm path` reported.
    pub apk_paths: Vec<String>,
    /// Products the entry list matched.
    pub protections: Vec<DetectedProtection>,
    /// Whether hooking the app's own Java classes can work as written.
    ///
    /// `false` for a packer: its classes are decrypted at run time, so
    /// `Java.use("com.example.Secret")` fails until the real loader has run.
    pub safe_to_hook_app_classes: bool,
    /// One sentence for the pre-flight advisory.
    pub summary: String,
}

impl ApkProtectionReport {
    /// Whether anything was detected.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.protections.is_empty()
    }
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
    /// Platform of every serial the last device scan reported.
    ///
    /// Cached so a command, a pre-flight report, and an MCP tool can ask "is this
    /// a USB iPhone?" without spawning `frida-ls-devices` again on every call.
    platforms: RwLock<HashMap<String, DevicePlatform>>,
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
            platforms: RwLock::new(HashMap::new()),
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
    /// Two sources answer, and the answer is the union. `adb devices -l` is the
    /// Android view; `frida-ls-devices` is the only one that can see a USB iPhone,
    /// which has no `adb` channel at all. Either source alone is enough for the
    /// picker to open, which is why a host with no `adb` still discovers a phone.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::AdbUnavailable`] when `adb` cannot be resolved or its server
    /// is not answering *and* Frida reports no USB device either.
    pub async fn devices(&self) -> Result<Vec<Device>, AppError> {
        let mut devices = match self
            .invoke(None, vec!["devices".to_owned(), "-l".to_owned()], true)
            .await
        {
            Ok(output) => parse::parse_devices(&output.stdout),
            Err(error) => {
                // A USB iPhone needs no `adb` at all, so the Frida device list is
                // consulted before the failure is reported. An empty answer keeps
                // the original adb error, which says more about a host with no
                // device attached than "nothing found" would.
                let usb = self.frida_usb_devices().await.unwrap_or_default();
                if usb.is_empty() {
                    return Err(error);
                }

                self.log(
                    LogLevel::Info,
                    SOURCE,
                    format!(
                        "adb is unavailable; {} device(s) found through Frida",
                        usb.len()
                    ),
                );
                self.cache_platforms(&usb);
                return Ok(usb);
            }
        };

        // Best effort: a missing `frida-ls-devices` is not a reason to hide the
        // devices adb already named.
        if let Ok(usb) = self.frida_usb_devices().await {
            for device in usb {
                if devices.iter().any(|known| known.serial == device.serial) {
                    continue;
                }
                devices.push(device);
            }
            devices.sort_by(|left, right| left.serial.cmp(&right.serial));
        }

        self.cache_platforms(&devices);
        self.log(
            LogLevel::Info,
            SOURCE,
            format!("{} device(s) attached", devices.len()),
        );

        Ok(devices)
    }

    /// Whether the last device scan reported `serial` as a USB iOS device.
    ///
    /// Answers `false` for a serial that was never seen: a device whose platform
    /// is unknown keeps getting the Android probes, which is exactly the
    /// behaviour every earlier build had.
    #[must_use]
    pub fn is_ios_serial(&self, serial: &str) -> bool {
        let serial = serial.trim();
        if serial.is_empty() {
            return false;
        }

        self.platforms
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(serial)
            .is_some_and(|platform| *platform == DevicePlatform::Ios)
    }

    /// Remembers the platform of every device a scan reported.
    fn cache_platforms(&self, devices: &[Device]) {
        let mut cache = self
            .platforms
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for device in devices {
            cache.insert(device.serial.clone(), device.platform);
        }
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

        // A restricted shell answers `ps -A` with a header and one or two rows,
        // which is indistinguishable from a healthy device with nothing running.
        // The Frida server knows the real list, so it gets one chance to disagree
        // — and the ADB answer is kept whenever it has more to say, which leaves
        // a host without `frida-ps` exactly as it was.
        if processes.len() <= RESTRICTED_PS_ROWS {
            if let Ok(reported) = self.frida_processes(Some(serial), None, None).await {
                if reported.len() > processes.len() {
                    self.log(
                        LogLevel::Info,
                        SOURCE,
                        format!(
                            "ps -A reported {} process(es); frida-ps reported {}",
                            processes.len(),
                            reported.len()
                        ),
                    );
                    return Ok(reported);
                }
            }
        }

        self.log(
            LogLevel::Info,
            SOURCE,
            format!("{} process(es) found", processes.len()),
        );

        Ok(processes)
    }

    /// Lists the processes `frida-ps` reports for a device or a remote endpoint.
    ///
    /// This is the list the Frida *server* believes in, so it is the only one
    /// that still sees every process on a build whose `adb shell` is restricted,
    /// and the only one that exists at all for a remote endpoint.
    ///
    /// `serial` and `remote_host` are mutually exclusive in practice: `-H` is
    /// emitted whenever a host is given, otherwise `-D <serial>`, and `-U` when a
    /// caller named neither. `token` is only ever sent next to `-H`, never
    /// logged, and never echoed in an error.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ToolchainMissing`] when `frida-ps` does not resolve,
    /// [`ErrorCode::DeviceNotFound`] for a malformed remote endpoint, and
    /// [`ErrorCode::ServerNotRunning`] when the server did not answer.
    pub async fn frida_processes(
        &self,
        serial: Option<&str>,
        remote_host: Option<&str>,
        token: Option<&str>,
    ) -> Result<Vec<ProcessInfo>, AppError> {
        let remote = remote_host.map(validate_remote_host).transpose()?;
        let serial = serial.map(str::trim).filter(|serial| !serial.is_empty());
        let token = token.map(str::trim).filter(|token| !token.is_empty());

        let mut argv = match (remote.as_deref(), serial) {
            (Some(host), _) => vec!["-H".to_owned(), host.to_owned()],
            (None, Some(serial)) => vec!["-D".to_owned(), serial.to_owned()],
            (None, None) => vec!["-U".to_owned()],
        };
        if let Some(token) = token {
            argv.push("--token".to_owned());
            argv.push(token.to_owned());
        }
        // The label is built without the token: a log line, an error detail, and
        // a support bundle all quote it.
        let label = match (remote.as_deref(), serial) {
            (Some(host), _) => format!("frida-ps -H {host}"),
            (None, Some(serial)) => format!("frida-ps -D {serial}"),
            (None, None) => "frida-ps -U".to_owned(),
        };

        let output = if let Some(host) = remote.as_deref() {
            if let Some(fast) = self
                .try_remote_python_probe(host, token, PY_REMOTE_PROCESSES)
                .await?
            {
                fast
            } else {
                let program = self.frida_ps_program()?;
                let spec = CommandSpec::new(program, argv, self.timing.command_timeout)
                    .with_env("PYTHONIOENCODING", "utf-8")
                    .with_env("PYTHONUTF8", "1");
                self.executor.execute(spec).await?
            }
        } else {
            let program = self.frida_ps_program()?;
            let spec = CommandSpec::new(program, argv, self.timing.command_timeout)
                .with_env("PYTHONIOENCODING", "utf-8")
                .with_env("PYTHONUTF8", "1");
            self.executor.execute(spec).await?
        };

        if !output.is_success() {
            let detail = redact(output.failure_text(), token);
            let code = if is_protocol_mismatch(&detail) {
                ErrorCode::ServerVersionMismatch
            } else {
                ErrorCode::ServerNotRunning
            };

            return Err(AppError::new(
                code,
                format!("{label} did not answer: no Frida server is reachable"),
            )
            .with_detail(detail));
        }

        let processes = parse::parse_frida_ps(&output.stdout);
        self.log(
            LogLevel::Info,
            SOURCE,
            format!("{} process(es) reported by {label}", processes.len()),
        );

        Ok(processes)
    }

    /// Lists the applications `frida-ps -ai` reports for a device, an endpoint,
    /// or the only attached USB device.
    ///
    /// This is the only application list that exists for a USB iPhone: there is
    /// no `pm list packages` without `adb`, and Frida's own transport already
    /// knows every installed bundle identifier. On Android it is the
    /// `frida-server`'s view, which also works on a build whose `adb shell` is
    /// restricted.
    ///
    /// `serial` and `remote_host` are mutually exclusive in practice: `-H` is
    /// emitted whenever a host is given, otherwise `-D <serial>`, and `-U` when a
    /// caller named neither. `token` is only ever sent next to `-H`, never
    /// logged, and never echoed in an error.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ToolchainMissing`] when `frida-ps` does not resolve,
    /// [`ErrorCode::DeviceNotFound`] for a malformed remote endpoint,
    /// [`ErrorCode::ServerVersionMismatch`] when the endpoint answered with a
    /// different protocol generation, and [`ErrorCode::ServerNotRunning`] when no
    /// Frida server answered at all.
    pub async fn frida_apps(
        &self,
        serial: Option<&str>,
        remote_host: Option<&str>,
        token: Option<&str>,
        include_system: bool,
    ) -> Result<Vec<AppEntry>, AppError> {
        let remote = remote_host.map(validate_remote_host).transpose()?;
        let serial = serial.map(str::trim).filter(|serial| !serial.is_empty());
        let token = token.map(str::trim).filter(|token| !token.is_empty());

        let mut argv = match (remote.as_deref(), serial) {
            (Some(host), _) => vec!["-H".to_owned(), host.to_owned()],
            (None, Some(serial)) => vec!["-D".to_owned(), serial.to_owned()],
            (None, None) => vec!["-U".to_owned()],
        };
        if let Some(token) = token {
            argv.push("--token".to_owned());
            argv.push(token.to_owned());
        }
        argv.push("-ai".to_owned());

        // The label is built without the token: a log line, an error detail, and
        // a support bundle all quote it.
        let label = match (remote.as_deref(), serial) {
            (Some(host), _) => format!("frida-ps -H {host} -ai"),
            (None, Some(serial)) => format!("frida-ps -D {serial} -ai"),
            (None, None) => "frida-ps -U -ai".to_owned(),
        };

        let output = if let Some(host) = remote.as_deref() {
            if let Some(fast) = self
                .try_remote_python_probe(host, token, PY_REMOTE_APPS)
                .await?
            {
                fast
            } else {
                let program = self.frida_ps_program()?;
                let spec = CommandSpec::new(program, argv, self.timing.command_timeout)
                    .with_env("PYTHONIOENCODING", "utf-8")
                    .with_env("PYTHONUTF8", "1");
                self.executor.execute(spec).await?
            }
        } else {
            let program = self.frida_ps_program()?;
            let spec = CommandSpec::new(program, argv, self.timing.command_timeout)
                .with_env("PYTHONIOENCODING", "utf-8")
                .with_env("PYTHONUTF8", "1");
            self.executor.execute(spec).await?
        };

        if !output.is_success() {
            let detail = redact(output.failure_text(), token);
            let code = if is_protocol_mismatch(&detail) {
                ErrorCode::ServerVersionMismatch
            } else {
                ErrorCode::ServerNotRunning
            };

            return Err(AppError::new(
                code,
                format!("{label} did not answer: no Frida server is reachable"),
            )
            .with_detail(detail));
        }

        let apps = parse::parse_frida_apps(&output.stdout, include_system);
        self.log(
            LogLevel::Info,
            SOURCE,
            format!("{} app(s) reported by {label}", apps.len()),
        );

        Ok(apps)
    }

    /// Reports whether a USB iOS device's LaunchDaemon `frida-server` answers.
    ///
    /// A USB iPhone has no `adb` channel, so `frida-ps -D <serial>` *is* the
    /// probe: it succeeds only when the jailbroken device is running a server the
    /// desktop CLI can talk to. A protocol error is reported as
    /// [`ServerState::Mismatch`] rather than as "not running", because the fix is
    /// a matching server build, not a restart.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial.
    pub async fn usb_frida_server_status(&self, serial: &str) -> Result<ServerStatus, AppError> {
        let serial = require_serial(serial)?;
        let cli_version = self.cli_version();

        let mut status = ServerStatus {
            state: ServerState::Stopped,
            pid: None,
            path: Some(USB_IOS_SERVER_PATH.to_owned()),
            server_version: None,
            cli_version: cli_version.clone(),
            version_match: false,
            error: None,
        };

        match self.frida_processes(Some(serial), None, None).await {
            Ok(processes) => {
                // A USB server is whatever generation the device runs; the CLI
                // that just listed its processes therefore agrees with it. The
                // list is only the liveness proof.
                status.state = ServerState::Running;
                status.server_version = cli_version;
                status.version_match = status.server_version.is_some();
                self.log(
                    LogLevel::Info,
                    SOURCE,
                    format!("USB device answered with {} process(es)", processes.len()),
                );
            }
            Err(error) => {
                let detail = error.detail.clone().unwrap_or_default();
                if is_protocol_mismatch(&detail) || is_protocol_mismatch(&error.message) {
                    status.state = ServerState::Mismatch;
                    status.error = Some(mismatch_message("the USB device"));
                    self.log(
                        LogLevel::Warn,
                        SOURCE,
                        "the USB device runs a Frida server of a different major version",
                    );
                } else {
                    status.error = Some(format!(
                        "No Frida server answered over USB: {}",
                        error.message
                    ));
                }
            }
        }

        Ok(status)
    }

    /// Probes a remote `frida-server` and reports it in the same shape as a
    /// device's [`ServerStatus`].
    ///
    /// A remote endpoint has no `adb` channel, so "is the server running?" is
    /// answered by whether `frida-ps -H <host>` can list processes: that call
    /// needs a live, authenticated server and nothing else. A connection or
    /// authentication failure is reported as [`ServerState::Stopped`], matching
    /// the non-fatal reporting [`Adb::server_status`] uses — a pre-flight report
    /// that cannot be produced is worse than one that says "not running".
    ///
    /// A protocol error is the exception: it means something *did* answer, just in
    /// a different Frida generation, so it is reported as
    /// [`ServerState::Mismatch`] with the fix instead of as a dead endpoint.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for a malformed endpoint.
    pub async fn remote_server_status(
        &self,
        host: &str,
        token: Option<&str>,
    ) -> Result<ServerStatus, AppError> {
        self.endpoint_server_status(host, token, false).await
    }

    /// Probes a `frida-gadget` endpoint and reports it like any other server.
    ///
    /// A gadget needs no `frida-server` binary, so "is it running?" is the same
    /// question as "is the app running with the gadget loaded?". The reported
    /// path makes the answer unambiguous: `gadget://<host>`, never a device path.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for a malformed endpoint.
    pub async fn gadget_server_status(
        &self,
        host: &str,
        token: Option<&str>,
    ) -> Result<ServerStatus, AppError> {
        self.endpoint_server_status(host, token, true).await
    }

    /// The shared body of the remote and gadget probes.
    async fn endpoint_server_status(
        &self,
        host: &str,
        token: Option<&str>,
        is_gadget: bool,
    ) -> Result<ServerStatus, AppError> {
        let host = validate_remote_host(host)?;
        let token = token.map(str::trim).filter(|token| !token.is_empty());
        let cli_version = self.cli_version();
        let label = if is_gadget { "gadget" } else { "remote server" };

        let mut status = ServerStatus {
            state: ServerState::Stopped,
            pid: None,
            path: Some(if is_gadget {
                format!("gadget://{host}")
            } else {
                format!("remote://{host}")
            }),
            server_version: None,
            cli_version: cli_version.clone(),
            version_match: false,
            error: None,
        };

        match self.frida_processes(None, Some(&host), token).await {
            Ok(processes) => {
                // The endpoint is whatever version its host runs; the CLI that
                // just talked to it therefore agrees with it by construction. The
                // list is only used as the liveness proof.
                status.state = ServerState::Running;
                status.server_version = cli_version.clone();
                status.version_match = cli_version.is_some();
                self.log(
                    LogLevel::Info,
                    SOURCE,
                    format!(
                        "{label} {host} answered with {} process(es)",
                        processes.len()
                    ),
                );
            }
            Err(error) => {
                let detail = error.detail.clone().unwrap_or_default();
                if is_protocol_mismatch(&detail) || is_protocol_mismatch(&error.message) {
                    status.state = ServerState::Mismatch;
                    status.error = Some(mismatch_message(&format!("the {label} at {host}")));
                    self.log(
                        LogLevel::Warn,
                        SOURCE,
                        format!("{label} {host} answered with a different Frida major version"),
                    );
                } else {
                    // The hint is the redacted message only: the token never
                    // reaches the log ring, and the host is echoed back as the
                    // endpoint the user configured.
                    status.error = Some(format!(
                        "The {label} {host} did not answer: {}",
                        error.message
                    ));
                    self.log(
                        LogLevel::Warn,
                        SOURCE,
                        format!("{label} {host} is not reachable"),
                    );
                }
            }
        }

        Ok(status)
    }

    /// Resolves `frida-ls-devices`, the one host tool that can name a USB iPhone.
    ///
    /// The Frida wheel installs it beside the CLI, so the CLI's own directory is
    /// searched first, then `PATH` — which covers the case where only the consol
    /// script was added to `PATH`.
    fn frida_ls_devices_program(&self) -> Result<PathBuf, AppError> {
        let platform = self.toolchain.platform();

        if let Ok(cli) = self.toolchain.resolve(Tool::Frida) {
            if let Some(directory) = cli.path.parent() {
                if let Some(found) = platform.find_in(&[directory.to_path_buf()], FRIDA_LS_DEVICES)
                {
                    return Ok(found);
                }
            }
        }

        platform
            .find_on_path(FRIDA_LS_DEVICES)
            .ok_or_else(|| AppError::toolchain_missing(FRIDA_LS_DEVICES))
    }

    /// Runs `frida-ls-devices` and keeps the USB devices it reports.
    ///
    /// Not a public probe: [`Adb::devices`] is the only caller, and a failure
    /// here must stay a best-effort detail of a larger answer rather than a
    /// second device-discovery API.
    async fn frida_usb_devices(&self) -> Result<Vec<Device>, AppError> {
        let program = self.frida_ls_devices_program()?;
        let timeout = self.timing.command_timeout.min(FRIDA_LS_DEVICES_TIMEOUT);
        let spec = CommandSpec::new(program, Vec::new(), timeout)
            .with_env("PYTHONIOENCODING", "utf-8")
            .with_env("PYTHONUTF8", "1");
        let output = self.executor.execute(spec).await?;

        if !output.is_success() {
            return Err(AppError::new(
                ErrorCode::ServerNotRunning,
                "frida-ls-devices did not answer",
            )
            .with_detail(redact(output.failure_text(), None)));
        }

        Ok(parse::parse_frida_ls_devices(&output.stdout))
    }

    /// Finds the Python interpreter installed beside the resolved `frida` or
    /// `frida-ps` executable, never guessing from `PATH`.
    fn remote_python_program(&self) -> Option<PathBuf> {
        let platform = self.toolchain.platform();
        let cli_path = self
            .toolchain
            .resolve(Tool::Frida)
            .or_else(|_| self.toolchain.resolve(Tool::FridaPs))
            .ok()?
            .path;
        let dir = cli_path.parent()?;
        let mut dirs = vec![dir.to_path_buf()];
        if let Some(parent) = dir.parent() {
            dirs.push(parent.to_path_buf());
        }
        platform.find_in(&dirs, "python")
    }

    /// Runs a direct `add_remote_device` probe through the sibling Python
    /// interpreter when one exists beside `frida`, avoiding `frida-ps`'s 30s
    /// `enumerate_devices()` stall on Windows. Falls back to `None` if no
    /// sibling interpreter exists or it lacks the `frida` module.
    async fn try_remote_python_probe(
        &self,
        host: &str,
        token: Option<&str>,
        script: &str,
    ) -> Result<Option<CommandOutput>, AppError> {
        let Some(python) = self.remote_python_program() else {
            return Ok(None);
        };

        let mut spec = CommandSpec::new(
            python,
            vec!["-u".to_owned(), "-c".to_owned(), script.to_owned()],
            self.timing.command_timeout,
        )
        .with_env("PYTHONIOENCODING", "utf-8")
        .with_env("PYTHONUTF8", "1")
        .with_env("FG_REMOTE_HOST", host);
        if let Some(token) = token {
            spec = spec.with_env("FG_REMOTE_TOKEN", token);
        }

        let output = self.executor.execute(spec).await?;
        if !output.is_success()
            && output
                .failure_text()
                .to_ascii_lowercase()
                .contains("no module named")
        {
            return Ok(None);
        }

        Ok(Some(output))
    }

    /// Resolves `frida-ps`, which the Frida wheel installs beside the CLI.
    ///
    /// The ladder already searches `PATH`, every interpreter environment, and the
    /// managed directories. A custom `frida` override can name a folder the
    /// ladder never visits, so that folder is the one extra place to look.
    fn frida_ps_program(&self) -> Result<PathBuf, AppError> {
        if let Ok(binding) = self.toolchain.resolve(Tool::FridaPs) {
            return Ok(binding.path);
        }

        if let Ok(cli) = self.toolchain.resolve(Tool::Frida) {
            if let Some(directory) = cli.path.parent() {
                if let Some(found) = self
                    .toolchain
                    .platform()
                    .find_in(&[directory.to_path_buf()], Tool::FridaPs.name())
                {
                    return Ok(found);
                }
            }
        }

        self.toolchain
            .platform()
            .find_on_path(Tool::FridaPs.name())
            .ok_or_else(|| AppError::toolchain_missing(Tool::FridaPs.name()))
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
            // Nothing is running, but "which server does this device have?" is
            // still answerable — and it is the answer the report needs, because a
            // device carrying `/data/local/tmp/frida-server-16` used to be
            // described as having no binary at all.
            status.path = self.stopped_server_path(serial, remote_path).await;
            return Ok(status);
        }

        status.state = ServerState::Running;
        status.pid = Some(pids.join(" "));

        let inspected = self.inspect_server(serial, remote_path, &pids).await;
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

        // A default path is a fallback, not a pin. When the caller named neither
        // a local artifact nor a remote path, the device's own
        // `frida-server-<version>` must be found even though the default path
        // does not exist — which is the difference between "restart the server
        // you already have" and "no server binary was found".
        let pinned = request.local_path.is_some()
            || request
                .remote_path
                .as_deref()
                .is_some_and(|path| !path.trim().is_empty());
        let preferred: Option<&str> = pinned.then_some(remote.as_str());

        let expected = match request.expected_version.as_deref() {
            Some(version) if !version.trim().is_empty() => parse::normalize_version(version),
            _ => self.cli_version().unwrap_or_default(),
        };

        if let Some(pids) = self.server_pid(&serial).await? {
            if !request.force_restart {
                // A running process is only trustworthy once its own version has
                // been read: "something called frida-server is running" is not
                // the same claim as "the device runs the CLI version".
                let running = self.server_status(&serial, preferred).await?;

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

        let (installed, version) = match request.local_path.as_deref() {
            Some(local) => {
                let target = self
                    .push_as(&serial, local, &remote, FRIDA_SERVER_NAME)
                    .await?;
                self.ensure_executable(&serial, &target).await?;
                let version = self.verify_server_binary(&serial, &target).await?;
                (target, version)
            }
            None => {
                self.select_and_verify_on_device_server(&serial, preferred, &expected)
                    .await?
            }
        };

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

    /// Collects the crash artifacts the device still has, best-effort per source.
    ///
    /// Nothing here can fail the call: a target that crashed is exactly when a
    /// buffer, a dropbox entry, or an app crash file may also be missing, and a
    /// caller that loses the two sources it *could* read because a third was
    /// denied has lost the diagnosis entirely. An empty
    /// [`CrashEvidence::is_empty`] result is the honest answer.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and nothing else.
    pub async fn collect_crash_evidence(
        &self,
        serial: &str,
        package: Option<&str>,
    ) -> Result<CrashEvidence, AppError> {
        let serial = require_serial(serial)?;
        let package = package
            .map(str::trim)
            .filter(|package| !package.is_empty())
            .map(str::to_owned);

        let crash_logcat = self
            .logcat_lines(serial, &["-b", "crash", "-t", "80"], MAX_CRASH_LOG_LINES)
            .await;
        let runtime_logcat = self
            .logcat_lines(
                serial,
                &["-t", "120", "-s", "AndroidRuntime", "DEBUG", "libc"],
                MAX_RUNTIME_LOG_LINES,
            )
            .await;
        let dropbox = self.dropbox_crash_lines(serial).await;

        let app_crash_logs = match package.as_deref() {
            Some(package) if is_safe_package_name(package) => {
                self.app_crash_logs(serial, package).await
            }
            // An unsafe name is never interpolated into a device path: the
            // allowlist is what keeps a caller's package from naming `..` or a
            // second shell command.
            _ => Vec::new(),
        };

        let evidence = CrashEvidence {
            serial: serial.to_owned(),
            package,
            collected_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            crash_logcat,
            runtime_logcat,
            dropbox,
            app_crash_logs,
            summary: String::new(),
        };

        let summary = summarise_evidence(&evidence);

        Ok(CrashEvidence {
            summary,
            ..evidence
        })
    }

    /// Inspects an installed APK for known packers and anti-analysis libraries.
    ///
    /// Read-only: `pm path`, `unzip -l`, `ls`. The report is advisory, so a
    /// device that denies a listing produces a clean report rather than an error;
    /// the only error is a package name that is not a package name.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial, and
    /// [`ErrorCode::ParamsInvalid`] for a name that is not an Android package.
    pub async fn inspect_apk_protections(
        &self,
        serial: &str,
        package: &str,
    ) -> Result<ApkProtectionReport, AppError> {
        let serial = require_serial(serial)?;
        let package = package.trim();

        if !is_safe_package_name(package) {
            return Err(AppError::new(
                ErrorCode::ParamsInvalid,
                "The package name is not a valid Android package",
            )
            .with_detail(format!(
                "{package:?} is not a dotted identifier, so it is never used in a device path"
            )));
        }

        let apk_paths = self.apk_paths(serial, package).await;
        let entries = self.apk_entries(serial, package, &apk_paths).await;
        let protections = detect_protections_from_entries(&entries);
        let safe_to_hook_app_classes = !protections
            .iter()
            .any(|protection| matches!(protection.category.as_str(), "packer" | "dex-protector"));

        let report = ApkProtectionReport {
            serial: serial.to_owned(),
            package: package.to_owned(),
            apk_paths,
            protections,
            safe_to_hook_app_classes,
            summary: String::new(),
        };

        let summary = summarise_protections(&report);

        Ok(ApkProtectionReport { summary, ..report })
    }

    /// The APK paths `pm path` reports for one package.
    async fn apk_paths(&self, serial: &str, package: &str) -> Vec<String> {
        let output = match self
            .shell_argv(
                serial,
                vec!["pm".to_owned(), "path".to_owned(), package.to_owned()],
                false,
            )
            .await
        {
            Ok(output) => output,
            Err(_) => return Vec::new(),
        };

        output
            .stdout
            .lines()
            .filter_map(|line| line.trim().strip_prefix("package:"))
            .map(str::trim)
            .filter(|path| is_safe_apk_path(path))
            .map(str::to_owned)
            .collect()
    }

    /// Every entry name the installed APKs and their native directories expose.
    async fn apk_entries(&self, serial: &str, package: &str, apk_paths: &[String]) -> Vec<String> {
        let mut entries: Vec<String> = Vec::new();

        for apk in apk_paths {
            let quoted = parse::shell_quote(apk);
            if let Ok(output) = self
                .shell_command_quiet(serial, &format!("unzip -l {quoted}"))
                .await
            {
                entries.extend(
                    output
                        .stdout
                        .lines()
                        .map(str::trim)
                        .filter(|line| !line.is_empty())
                        .map(str::to_owned),
                );
            }
        }

        for directory in protection_directories(package, apk_paths) {
            let quoted = parse::shell_quote(&directory);
            let listing = format!("ls -1R {quoted} 2>/dev/null");

            let output = match self.root_shell(serial, &listing).await {
                Ok(output) => output,
                Err(_) => continue,
            };

            entries.extend(
                output
                    .stdout
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(str::to_owned),
            );
        }

        entries
    }

    /// The tail of one `logcat` buffer, as lines.
    async fn logcat_lines(&self, serial: &str, args: &[&str], limit: usize) -> Vec<String> {
        let mut argv: Vec<String> = Vec::with_capacity(args.len() + 2);
        argv.push("logcat".to_owned());
        argv.push("-d".to_owned());
        argv.extend(args.iter().map(|argument| (*argument).to_owned()));

        match self.shell_argv(serial, argv, false).await {
            Ok(output) => tail_lines(&output.stdout, limit),
            Err(_) => Vec::new(),
        }
    }

    /// The tail of the system dropbox native/app crash report.
    async fn dropbox_crash_lines(&self, serial: &str) -> Vec<String> {
        let command = "dumpsys dropbox --print data_app_native_crash data_app_crash";

        match self.root_shell(serial, command).await {
            Ok(output) => tail_lines(&output.stdout, MAX_DROPBOX_LINES),
            Err(_) => Vec::new(),
        }
    }

    /// The newest crash files an app wrote into its own private directory.
    async fn app_crash_logs(&self, serial: &str, package: &str) -> Vec<AppCrashFile> {
        let mut files: Vec<AppCrashFile> = Vec::new();

        for directory in app_crash_directories(package) {
            if files.len() >= MAX_APP_CRASH_FILES {
                break;
            }

            let quoted = parse::shell_quote(&directory);
            let listing = format!("ls -t {quoted} 2>/dev/null | head -n {MAX_APP_CRASH_FILES}");
            let Ok(output) = self.root_shell(serial, &listing).await else {
                continue;
            };

            for name in output
                .stdout
                .lines()
                .map(str::trim)
                .filter(|name| !name.is_empty())
            {
                if files.len() >= MAX_APP_CRASH_FILES {
                    break;
                }
                if !is_safe_file_name(name) {
                    continue;
                }

                let path = format!("{directory}/{name}");
                let quoted_path = parse::shell_quote(&path);
                let reader = if name.ends_with(".gz") {
                    format!("gzip -dc {quoted_path} 2>/dev/null | head -n {MAX_APP_CRASH_LINES}")
                } else {
                    format!("head -n {MAX_APP_CRASH_LINES} {quoted_path} 2>/dev/null")
                };

                let Ok(read) = self.root_shell(serial, &reader).await else {
                    continue;
                };
                let lines = first_lines(&read.stdout, MAX_APP_CRASH_LINES);
                if lines.is_empty() {
                    continue;
                }

                files.push(AppCrashFile { path, lines });
            }
        }

        files
    }

    /// Runs one command through `su -c` and falls back to the plain shell.
    async fn root_shell(&self, serial: &str, command: &str) -> Result<ShellOutput, AppError> {
        let root = format!("su -c {}", parse::shell_quote(command));

        if let Ok(output) = self.shell_command_quiet(serial, &root).await {
            if !output.trimmed().is_empty() || output.exit_code == Some(0) {
                return Ok(output);
            }
        }

        self.shell_command_quiet(serial, command).await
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

    /// Locates an on-device `frida-server` binary whose `--version` matches
    /// `expected_version` without modifying the device.
    ///
    /// Checks the primary candidate first, then scans sibling `frida-server*`
    /// binaries in the same directory (such as `/data/local/tmp/frida-server-16`)
    /// so a phone carrying multiple Frida builds still pairs automatically with
    /// the desktop CLI.
    pub async fn find_matching_server_binary(
        &self,
        serial: &str,
        preferred: Option<&str>,
        expected_version: &str,
    ) -> Option<(String, String)> {
        let serial = require_serial(serial).ok()?;
        let expected = parse::normalize_version(expected_version);
        if expected.is_empty() {
            return None;
        }

        let mut checked = Vec::new();

        if let Ok(primary) = self.find_server_binary(serial, preferred).await {
            if let Ok(version) = self.verify_server_binary(serial, &primary).await {
                if versions_match(&version, &expected) {
                    return Some((primary, version));
                }
            }
            checked.push(primary);
        }

        for candidate in self.list_sibling_servers(serial, preferred).await {
            if checked.contains(&candidate) {
                continue;
            }
            checked.push(candidate.clone());
            if let Ok(version) = self.verify_server_binary(serial, &candidate).await {
                if versions_match(&version, &expected) {
                    return Some((candidate, version));
                }
            }
        }

        None
    }

    /// Picks and verifies the best on-device binary to start: primary when it
    /// matches (or no version is pinned), otherwise any sibling `frida-server*`
    /// binary matching `expected`.
    async fn select_and_verify_on_device_server(
        &self,
        serial: &str,
        preferred: Option<&str>,
        expected: &str,
    ) -> Result<(String, String), AppError> {
        let primary = self.find_server_binary(serial, preferred).await;

        let primary_result = match primary {
            Ok(path) => {
                self.ensure_executable(serial, &path).await?;
                let version = self.verify_server_binary(serial, &path).await?;
                if expected.trim().is_empty() || versions_match(&version, expected) {
                    return Ok((path, version));
                }
                Ok((path, version))
            }
            Err(error) => Err(error),
        };

        if !expected.trim().is_empty() {
            let skip = primary_result.as_ref().ok().map(|(path, _)| path.as_str());
            for candidate in self.list_sibling_servers(serial, preferred).await {
                if skip == Some(candidate.as_str()) {
                    continue;
                }
                if self.ensure_executable(serial, &candidate).await.is_err() {
                    continue;
                }
                if let Ok(version) = self.verify_server_binary(serial, &candidate).await {
                    if versions_match(&version, expected) {
                        return Ok((candidate, version));
                    }
                }
            }
        }

        primary_result
    }

    /// The on-device binary a stopped device still carries.
    ///
    /// The version-matching search runs first, so a phone holding both
    /// `frida-server-16` and a stale default reports the one that pairs with the
    /// desktop CLI. It is read-only: no `chmod`, no `--version` write, no launch.
    async fn stopped_server_path(&self, serial: &str, preferred: Option<&str>) -> Option<String> {
        if let Some(cli) = self.cli_version() {
            if let Some((path, _)) = self
                .find_matching_server_binary(serial, preferred, &cli)
                .await
            {
                return Some(path);
            }
        }

        self.find_server_binary(serial, preferred).await.ok()
    }

    /// Lists sibling `frida-server*` files in the parent directory of
    /// `preferred` and [`DEFAULT_SERVER_PATH`], skipping non-binary companions.
    async fn list_sibling_servers(&self, serial: &str, preferred: Option<&str>) -> Vec<String> {
        let mut dirs = Vec::new();
        for raw in preferred
            .into_iter()
            .chain(std::iter::once(DEFAULT_SERVER_PATH))
        {
            let Ok(normalized) = parse::normalize_remote_path(Some(raw)) else {
                continue;
            };
            let dir = if normalized.ends_with('/') {
                normalized.trim_end_matches('/').to_owned()
            } else {
                normalized
                    .rsplit_once('/')
                    .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
                    .unwrap_or("/data/local/tmp")
                    .to_owned()
            };
            if !dir.is_empty() && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }

        let mut found = Vec::new();
        for dir in dirs {
            let quoted = parse::shell_quote(&dir);
            let command = format!(
                "for f in {quoted}/{FRIDA_SERVER_NAME}*; do \
                 if [ -f \"$f\" ]; then printf '%s\\n' \"$f\"; fi; done"
            );
            let Ok(output) = self.shell_command_quiet(serial, &command).await else {
                continue;
            };
            for line in output.stdout.lines() {
                let candidate = line.trim();
                if candidate.is_empty()
                    || !parse::is_safe_remote_path(candidate)
                    || is_companion_file(candidate)
                {
                    continue;
                }
                if !found.iter().any(|existing| existing == candidate) {
                    found.push(candidate.to_owned());
                }
            }
        }

        found
    }

    /// Resolves the executable backing a running `frida-server` PID when root
    /// or shell permissions allow reading `/proc/<pid>/exe`.
    async fn running_server_exe(&self, serial: &str, pid: &str) -> Option<String> {
        let pid = pid.trim();
        if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }

        let target = format!("/proc/{pid}/exe");
        let readlink = format!("readlink {target}");
        let strategies = [format!("su -c {}", parse::shell_quote(&readlink)), readlink];

        for command in strategies {
            let Ok(output) = self.shell_command_quiet(serial, &command).await else {
                continue;
            };
            let path = parse::first_non_empty_line(&output.stdout);
            let cleaned = path.strip_suffix(" (deleted)").unwrap_or(&path).trim();
            if !cleaned.is_empty() && parse::is_safe_remote_path(cleaned) {
                return Some(cleaned.to_owned());
            }
        }

        None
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
    async fn inspect_server(
        &self,
        serial: &str,
        preferred: Option<&str>,
        pids: &[String],
    ) -> Inspected {
        if let Some(pid) = pids.first() {
            if let Some(exe) = self.running_server_exe(serial, pid).await {
                if let Ok(version) = self.verify_server_binary(serial, &exe).await {
                    return Inspected {
                        path: Some(exe),
                        version: Some(version),
                    };
                }
            }
        }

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
/// The package names a device path may be built from.
///
/// A package name reaches `pm path`, `unzip -l`, and a `/data/data/<pkg>` path, so
/// it is checked against Android's own grammar — a leading letter, then dotted
/// identifier segments — before anything is composed. That single allowlist is
/// what makes `..`, `;`, and a second shell command unrepresentable.
pub(crate) fn is_safe_package_name(name: &str) -> bool {
    let name = name.trim();

    if name.is_empty() || name.len() > 255 {
        return false;
    }

    let mut segments = name.split('.');
    let Some(first) = segments.next() else {
        return false;
    };

    let mut valid = first
        .chars()
        .next()
        .is_some_and(|character| character.is_ascii_alphabetic())
        && first
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_');

    let mut rest = 0;

    for segment in segments {
        rest += 1;
        valid = valid
            && !segment.is_empty()
            && segment
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_');
    }

    valid && rest >= 1
}

/// Whether a device path `pm path` reported may be used as an APK path.
///
/// Broader than [`parse::is_safe_remote_path`] on purpose: an Android 11+ install
/// path is `/data/app/~~XyZ==/com.example.app-1==/base.apk`, and `~` and `=` are
/// ordinary characters there. Neither can end a quoted shell word, and the path
/// is always quoted, so the rule is "absolute, no whitespace, no quote, no `..`".
pub(crate) fn is_safe_apk_path(path: &str) -> bool {
    let path = path.trim();

    path.starts_with('/')
        && path.len() <= 512
        && !path.contains("..")
        && path.chars().all(|character| {
            character.is_ascii_alphanumeric()
                || matches!(character, '/' | '.' | '_' | '-' | '~' | '=' | '+')
        })
}

/// The file names a device directory listing may name.
///
/// A listing result is used to build one more device path, so it is held to the
/// same rule: no separator, no `..`, nothing a shell would expand.
fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && name.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
}

/// The directories a packer hides its native libraries in.
///
/// `lib` beside every installed APK covers the normal split layout, and
/// `/data/data/<pkg>/.jiagu` is the directory 360 Jiagu unpacks into.
fn protection_directories(package: &str, apk_paths: &[String]) -> Vec<String> {
    let mut directories: Vec<String> = Vec::new();

    for apk in apk_paths {
        let Some(parent) = apk.rsplit_once('/').map(|(directory, _)| directory) else {
            continue;
        };
        if parent.is_empty() {
            continue;
        }

        let directory = format!("{parent}/lib");
        if !directories.contains(&directory) {
            directories.push(directory);
        }
    }

    let jiagu = format!("/data/data/{package}/.jiagu");
    if !directories.contains(&jiagu) {
        directories.push(jiagu);
    }

    directories
}

/// The private directories an app writes its own crash logs into.
fn app_crash_directories(package: &str) -> Vec<String> {
    vec![
        format!("/data/data/{package}/crashsdk/logs"),
        format!("/data/data/{package}/files/tombstones"),
    ]
}

/// The last `limit` non-empty lines of `text`.
fn tail_lines(text: &str, limit: usize) -> Vec<String> {
    let mut lines: Vec<String> = text
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect();

    if lines.len() > limit {
        lines.drain(..lines.len() - limit);
    }

    lines
}

/// The first `limit` non-empty lines of `text`.
fn first_lines(text: &str, limit: usize) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .take(limit)
        .map(str::to_owned)
        .collect()
}

/// One sentence describing what a crash collection found.
fn summarise_evidence(evidence: &CrashEvidence) -> String {
    if evidence.is_empty() {
        return "No crash evidence was readable on the device".to_owned();
    }

    let mut parts: Vec<String> = Vec::new();
    if !evidence.crash_logcat.is_empty() {
        parts.push(format!("{} crash log line(s)", evidence.crash_logcat.len()));
    }
    if !evidence.runtime_logcat.is_empty() {
        parts.push(format!(
            "{} runtime log line(s)",
            evidence.runtime_logcat.len()
        ));
    }
    if !evidence.dropbox.is_empty() {
        parts.push(format!("{} dropbox line(s)", evidence.dropbox.len()));
    }
    if !evidence.app_crash_logs.is_empty() {
        parts.push(format!(
            "{} app crash file(s)",
            evidence.app_crash_logs.len()
        ));
    }

    format!("Collected {}", parts.join(", "))
}

/// One sentence describing what a protection survey found.
fn summarise_protections(report: &ApkProtectionReport) -> String {
    if report.protections.is_empty() {
        return "No known packer or anti-debug library was found in the installed APKs".to_owned();
    }

    let vendors: Vec<&str> = report
        .protections
        .iter()
        .map(|protection| protection.vendor.as_str())
        .collect();

    let advice = if report.safe_to_hook_app_classes {
        "app classes can be hooked as written"
    } else {
        "app classes are decrypted at run time, so hook after the class loader has run"
    };

    format!("Detected {}: {advice}", vendors.join(", "))
}

/// One packer or anti-analysis product and the entries that identify it.
struct ProtectionRule {
    /// Product name.
    vendor: &'static str,
    /// What the product does to a script.
    category: &'static str,
    /// Lower-cased entry fragments that identify the product.
    markers: &'static [&'static str],
    /// How likely a naive hook fails.
    risk_level: &'static str,
    /// What actually works against it.
    hook_advice: &'static str,
}

/// Every product this build knows, in detection order.
///
/// The markers are the library and asset names the products ship, not
/// heuristics: a `.so` called `libjiagu` is 360 Jiagu, and no ordinary app ships
/// one by accident.
const PROTECTION_RULES: &[ProtectionRule] = &[
    ProtectionRule {
        vendor: "360 Jiagu",
        category: "packer",
        markers: &["libjiagu", ".jiagu"],
        risk_level: "high",
        hook_advice: "Attach before the app decrypts, then hook Java.enumerateClassLoaders and the native JNI registration; app classes are not statically visible.",
    },
    ProtectionRule {
        vendor: "Tencent Legu",
        category: "packer",
        markers: &["libshella", "libshellx", "libtup.so", "mix.dex"],
        risk_level: "high",
        hook_advice: "Hook the shell's Application.attachBaseContext and enumerate the decrypted loader; static Java.use of app classes fails.",
    },
    ProtectionRule {
        vendor: "Bangcle SecShell",
        category: "packer",
        markers: &["libsecexe", "libsecmain", "libdexhelper", "secdata0.jar"],
        risk_level: "high",
        hook_advice: "Hook libsecexe's dex-load entry point and dump classes after loading; the app's own dex is not on disk.",
    },
    ProtectionRule {
        vendor: "iJiami",
        category: "packer",
        markers: &["libexec.so", "libexecmain.so", "ijiami"],
        risk_level: "high",
        hook_advice: "Hook the iJiami class loader after attachBaseContext and dump the decrypted dex before hooking app classes.",
    },
    ProtectionRule {
        vendor: "Baidu Protect",
        category: "packer",
        markers: &["libbaiduprotect"],
        risk_level: "high",
        hook_advice: "Hook the Baidu shell's loader and dump the decrypted dex; the shell also installs its own anti-debug checks.",
    },
    ProtectionRule {
        vendor: "NetEase Yidun",
        category: "anti-tamper",
        markers: &["libnesec.so"],
        risk_level: "medium",
        hook_advice: "Yidun inspects the process and its signature; hook after startup, keep stdout quiet, and avoid replacing its own exports.",
    },
    ProtectionRule {
        vendor: "Dingxiang Naga",
        category: "anti-debug",
        markers: &["libx3g.so", "libddog.so", "libfdog.so"],
        risk_level: "high",
        hook_advice: "Naga detects ptrace, so spawn with a suspended main thread rather than attach, and hook its detection functions first.",
    },
    ProtectionRule {
        vendor: "KiwiSec PayEgis",
        category: "anti-tamper",
        markers: &["libkwscmm.so", "libegis.so"],
        risk_level: "medium",
        hook_advice: "PayEgis verifies its own memory; hook its integrity check before installing any other hook.",
    },
];

/// How many matching entries one detection quotes.
const MAX_INDICATORS: usize = 6;

/// Detects the known products in a list of APK or directory entries.
///
/// A pure function of its input: no device, no clock, no filesystem, so the
/// detector is exactly as testable as the entry list a device produced. The match
/// is a case-insensitive substring, because `libjiagu.so` also appears as
/// `lib/libjiagu_v7.so` on some builds.
#[must_use]
pub fn detect_protections_from_entries(entries: &[String]) -> Vec<DetectedProtection> {
    let mut detected: Vec<DetectedProtection> = Vec::new();

    for rule in PROTECTION_RULES {
        let mut indicators: Vec<String> = Vec::new();

        for entry in entries {
            let lowered = entry.trim().to_ascii_lowercase();
            if lowered.is_empty() {
                continue;
            }

            if rule.markers.iter().any(|marker| lowered.contains(marker)) {
                let shown = entry.trim();

                if !indicators.iter().any(|existing| existing == shown) {
                    indicators.push(shown.to_owned());
                }
                if indicators.len() >= MAX_INDICATORS {
                    break;
                }
            }
        }

        if indicators.is_empty() {
            continue;
        }

        detected.push(DetectedProtection {
            vendor: rule.vendor.to_owned(),
            category: rule.category.to_owned(),
            indicators,
            risk_level: rule.risk_level.to_owned(),
            hook_advice: rule.hook_advice.to_owned(),
        });
    }

    detected
}

pub fn versions_match(actual: &str, expected: &str) -> bool {
    parse::versions_match(actual, expected)
}

/// Characters that would turn a `frida-server` endpoint into something else.
///
/// None of them can appear in a `host:port` value, and every one of them is an
/// operator in some shell or URL grammar, so refusing them is the one rule that
/// keeps a pasted value from becoming a second command later.
const FORBIDDEN_HOST_CHARS: [char; 9] = [';', '&', '|', '$', '`', '"', '\'', '<', '>'];

/// Checks and trims a remote `frida-server` endpoint (`host:port`).
///
/// The rules are deliberately strict and purely syntactic: no whitespace, no
/// control characters, no NUL, and no shell metacharacters. The value is handed
/// to the Frida CLI as one argument and to the Python bridge as a JSON string,
/// so anything that could be re-parsed as two arguments is refused here rather
/// than interpreted somewhere else.
///
/// # Errors
///
/// [`ErrorCode::DeviceNotFound`] for an empty or malformed endpoint, with the
/// "pick the endpoint again" recovery a typo calls for. The message never echoes
/// the rejected value, because it may carry a control character.
pub fn validate_remote_host(host: &str) -> Result<String, AppError> {
    let host = host.trim();

    if host.is_empty() {
        return Err(AppError::new(
            ErrorCode::DeviceNotFound,
            "No remote frida-server endpoint is configured: enter host:port",
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::Redetect)));
    }

    let malformed = host.chars().any(|character| {
        character.is_whitespace()
            || character.is_control()
            || FORBIDDEN_HOST_CHARS.contains(&character)
    });

    if malformed {
        return Err(AppError::new(
            ErrorCode::DeviceNotFound,
            "The remote frida-server endpoint is not a valid host:port value",
        )
        .with_detail(
            "a remote host may not contain whitespace, control characters, or any of ; & | $ ` \" ' < >",
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::Redetect)));
    }

    Ok(host.to_owned())
}

/// Companion extensions that sit beside `frida-server*` binaries and are never
/// executables themselves.
fn is_companion_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".log", ".xz", ".gz", ".tar", ".zip", ".txt", ".json", ".js", ".bak", ".sha256", ".md",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

/// The name a push log line uses for `local`.
fn pushed_name(local: &Path) -> String {
    local.file_name().map_or_else(
        || "the artifact".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Replaces a secret inside `text`, when one is known.
///
/// A CLI's stderr is quoted into an `AppError` detail, which reaches the terminal
/// and a support bundle. A remote token must never be readable there, and the
/// failure text is the one string this module does not compose itself.
fn redact(text: &str, secret: Option<&str>) -> String {
    match secret.filter(|secret| !secret.is_empty()) {
        Some(secret) => text.replace(secret, "[redacted]"),
        None => text.to_owned(),
    }
}

/// Whether a failure text says the two Frida generations speak different
/// protocols, rather than that nothing answered.
///
/// Frida 17's own wording is "please ensure that major versions match", and a
/// typed `frida.ProtocolError` is what a Python client raises when it does not.
/// Both mean the same thing and both have the same fix, so they are recognised
/// in one place.
fn is_protocol_mismatch(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();

    lowered.contains("major versions match")
        || lowered.contains("major version mismatch")
        || lowered.contains("protocolerror")
        || lowered.contains("protocol error")
}

/// The actionable explanation a protocol-generation mismatch earns.
fn mismatch_message(subject: &str) -> String {
    format!(
        "{subject} answered with a different Frida major version, so the desktop CLI and the server \
         cannot speak to each other (a Frida 16 CLI cannot drive a Frida 17 server, or the other \
         way round). Install the frida-server build that matches the desktop CLI in Settings → \
         Toolchain, or install the CLI that matches the server."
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
