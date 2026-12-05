//! Toolchain resolution and version truth (docs/ARCHITECTURE.md §4.2, §5,
//! ADR-002).
//!
//! "Elastic" means resolution is per tool, not per install: `adb` may come from
//! the system while `frida` comes from a managed directory. The ladder below is
//! the whole interface a caller has to know:
//!
//! | # | Source            | Failure                                              |
//! | - | ----------------- | ---------------------------------------------------- |
//! | 1 | Custom override   | Hard error with a "reset override" recovery; never falls through |
//! | 2 | `PATH`            | Continue                                             |
//! | 3 | `VIRTUAL_ENV`     | Continue                                             |
//! | 4 | `CONDA_PREFIX`    | Continue                                             |
//! | 5 | pipx              | Continue                                             |
//! | 6 | Managed directory | Only when opted in or configured; continue           |
//! | 7 | Missing           | [`ErrorCode::ToolchainMissing`] naming every probe   |
//!
//! Two invariants hold for everything that leaves this module:
//!
//! - **Every binding has a live version.** A path that exists but cannot answer
//!   its own version probe is not a binding; it is an attempt, and attempts are
//!   reported so a surprising resolution is explainable before a run.
//! - **An explicit override never silently falls through.** A stale override is
//!   a hard error the user can clear, not a reason to run a different binary.
//!
//! The same module owns the two artifacts a run needs on top of the CLI: the
//! opt-in managed install ([`PrepareRequest`]) and the on-demand single-ABI
//! server cache ([`ServerCache`]). Both cross the [`HttpTransport`] seam, so no
//! test touches the network.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use serde::{Serialize, Serializer};

use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};
use crate::events::{EventSink, NoopEventSink};
use crate::platform::Platform;

mod archive;
mod managed;
mod progress;
mod server;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod transport;

pub use managed::{PrepareRequest, PreparedTool};
pub use server::{Abi, ServerArtifact, ServerCache, ServerRequest};
pub use transport::{FakeHttpTransport, HttpTransport, ReqwestTransport};

/// Directory this module owns under the platform's cache root.
pub const TOOLCHAIN_DIR: &str = "toolchain";

/// Subdirectory of [`TOOLCHAIN_DIR`] that holds the single-ABI server cache.
pub const SERVER_DIR: &str = "server";

/// Subdirectory of [`TOOLCHAIN_DIR`] that holds opt-in managed installs.
const MANAGED_DIR: &str = "managed";

/// Mirror the resolver falls back to when the settings name none.
pub const DEFAULT_MIRROR_BASE_URL: &str = "https://github.com/frida/frida/releases";

/// Bytes of a probe's output the resolver keeps; the rest is drained unread.
const PROBE_OUTPUT_CAP: usize = 8 * 1024;

/// How often a running probe is polled for exit.
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Probe deadline used when the configuration names none.
const DEFAULT_PROBE_DEADLINE: Duration = Duration::from_secs(5);

/// Longest summary of a probe's output kept in an attempt.
const PROBE_SUMMARY_CHARS: usize = 120;

/// A tool this application resolves, probes, and runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tool {
    /// Android Debug Bridge.
    Adb,
    /// The Frida CLI.
    Frida,
    /// The Frida process lister, resolved when it is installed beside the CLI.
    FridaPs,
}

impl Tool {
    /// Every tool, in ladder order for the snapshot.
    pub const ALL: [Self; 3] = [Self::Adb, Self::Frida, Self::FridaPs];

    /// File name the tool has on this host, before the OS suffix is applied.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Adb => "adb",
            Self::Frida => "frida",
            Self::FridaPs => "frida-ps",
        }
    }

    /// Arguments that make the tool print its own version.
    const fn probe_args(self) -> &'static [&'static str] {
        match self {
            Self::Adb => &["version"],
            Self::Frida | Self::FridaPs => &["--version"],
        }
    }

    /// Reads a tool name back, for a command that carries one from the UI.
    ///
    /// Only the two tools a user can override are accepted: `frida-ps` is
    /// resolved beside the CLI and is never named on its own.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "adb" => Some(Self::Adb),
            "frida" => Some(Self::Frida),
            _ => None,
        }
    }
}

impl fmt::Display for Tool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// Where a binding came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSource {
    /// The user's explicit override.
    Custom,
    /// The process `PATH`.
    Path,
    /// The active virtual environment.
    Venv,
    /// The active conda prefix.
    Conda,
    /// A pipx installation.
    Pipx,
    /// The opt-in managed directory.
    Managed,
}

impl ToolSource {
    /// Every source, in ladder order.
    pub const ALL: [Self; 6] = [
        Self::Custom,
        Self::Path,
        Self::Venv,
        Self::Conda,
        Self::Pipx,
        Self::Managed,
    ];

    /// The exact string this source serialises to.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Custom => "custom",
            Self::Path => "path",
            Self::Venv => "venv",
            Self::Conda => "conda",
            Self::Pipx => "pipx",
            Self::Managed => "managed",
        }
    }

    /// The label the workbench shows beside a binding.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Custom => "Custom path",
            Self::Path => "System PATH",
            Self::Venv => "Virtual environment",
            Self::Conda => "Conda environment",
            Self::Pipx => "pipx",
            Self::Managed => "Managed",
        }
    }
}

/// A version a tool reported about itself.
///
/// Comparison is numeric and right-padded, so `1.0.41` sorts above `1.0.9` and
/// `17.16` equals `17.16.0`. The text a user sees is exactly what the tool
/// printed, because a surprising version has to be recognisable.
#[derive(Debug, Clone)]
pub struct Version {
    raw: String,
    parts: Vec<u32>,
}

impl Version {
    /// Reads the first numeric version out of a tool's output.
    ///
    /// A version needs at least two components, which is what keeps `frida-ps`
    /// from being read as version `16`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = text.as_bytes();
        let mut index = 0;

        while index < bytes.len() {
            if !bytes[index].is_ascii_digit() {
                index += 1;
                continue;
            }

            let start = index;
            let mut end = index;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }

            let candidate = text[start..end].trim_end_matches('.');
            if let Some(version) = Self::parse_bare(candidate) {
                return Some(version);
            }

            index = end.max(index + 1);
        }

        None
    }

    fn parse_bare(text: &str) -> Option<Self> {
        let mut parts = Vec::new();
        for component in text.split('.') {
            parts.push(component.parse::<u32>().ok()?);
        }

        if parts.len() < 2 || parts.len() > 4 {
            return None;
        }

        Some(Self {
            raw: text.to_owned(),
            parts,
        })
    }

    /// The version exactly as the tool printed it.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// The numeric components.
    #[must_use]
    pub fn parts(&self) -> &[u32] {
        &self.parts
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for Version {}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let length = self.parts.len().max(other.parts.len());

        for index in 0..length {
            let left = self.parts.get(index).copied().unwrap_or_default();
            let right = other.parts.get(index).copied().unwrap_or_default();
            match left.cmp(&right) {
                std::cmp::Ordering::Equal => continue,
                ordering => return ordering,
            }
        }

        std::cmp::Ordering::Equal
    }
}

impl std::hash::Hash for Version {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // `Ord` pads to the longer component list, so trailing zeros are equal:
        // `17.16 == 17.16.0`, and an all-zero suffix is `0.0 == 0`. They must
        // therefore not reach the hasher, or equal versions would hash
        // differently and break a map keyed by a version.
        let significant = self
            .parts
            .iter()
            .rposition(|part| *part != 0)
            .map_or(0, |last| last + 1);

        significant.hash(state);
        for part in &self.parts[..significant] {
            part.hash(state);
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.raw)
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

/// A resolved tool: where it is, what it says its version is, and whence it came.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolBinding {
    /// Which tool this is.
    pub tool: Tool,
    /// Absolute path of the executable.
    pub path: PathBuf,
    /// Version the executable reported during resolution.
    pub version: Version,
    /// Source the executable was resolved from.
    pub source: ToolSource,
}

impl ToolBinding {
    /// The text the workbench puts beside the tool: version and provenance.
    #[must_use]
    pub fn label(&self) -> String {
        format!("{} ({})", self.version, self.source.label())
    }
}

/// Why one candidate did not become a binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "detail")]
pub enum ProbeFailure {
    /// Nothing exists at the candidate location.
    NotFound,
    /// The file exists but is not executable on this host.
    NotExecutable,
    /// The probe could not start, exited non-zero, or missed its deadline.
    ProbeFailed(String),
    /// The probe ran but printed no version this module understands.
    NoVersion(String),
}

impl ProbeFailure {
    /// One line a user can read, without a stack trace.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::NotFound => "not found".to_owned(),
            Self::NotExecutable => "not executable".to_owned(),
            Self::ProbeFailed(reason) => format!("the version probe failed: {reason}"),
            Self::NoVersion(output) => format!("the version probe printed no version: {output}"),
        }
    }
}

/// One probe the resolver tried, successful or not.
///
/// The list is the audit trail behind a binding and, on failure, the detail of
/// the [`ErrorCode::ToolchainMissing`] error: "we looked here" is the difference
/// between a fixable report and "frida was not found".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeAttempt {
    /// Ladder step that produced the candidate.
    pub source: ToolSource,
    /// Candidate path, or the directory a candidate was searched in.
    pub path: Option<PathBuf>,
    /// Why the candidate was rejected.
    pub failure: ProbeFailure,
}

/// One tool's resolution outcome plus the probes behind it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolState {
    /// Which tool this is.
    pub tool: Tool,
    /// The binding, when the tool resolved.
    pub binding: Option<ToolBinding>,
    /// The typed failure, when it did not.
    pub error: Option<AppError>,
    /// Every candidate probed, in ladder order.
    pub attempts: Vec<ProbeAttempt>,
}

impl ToolState {
    fn ready(binding: ToolBinding, attempts: Vec<ProbeAttempt>) -> Self {
        Self {
            tool: binding.tool,
            binding: Some(binding),
            error: None,
            attempts,
        }
    }

    fn failed(tool: Tool, error: AppError, attempts: Vec<ProbeAttempt>) -> Self {
        Self {
            tool,
            binding: None,
            error: Some(error),
            attempts,
        }
    }

    /// Whether the tool resolved to a probed binding.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.binding.is_some()
    }

    /// The binding, when the tool resolved.
    #[must_use]
    pub fn binding(&self) -> Option<&ToolBinding> {
        self.binding.as_ref()
    }

    /// The typed failure, when the tool did not resolve.
    #[must_use]
    pub fn error(&self) -> Option<&AppError> {
        self.error.as_ref()
    }

    /// Folds this state into the result a caller expects.
    fn into_result(self) -> Result<ToolBinding, AppError> {
        match (self.binding, self.error) {
            (Some(binding), _) => Ok(binding),
            (None, Some(error)) => Err(error),
            (None, None) => Err(AppError::new(
                ErrorCode::ToolchainMissing,
                format!("{} was not found on this host", self.tool.name()),
            )),
        }
    }
}

/// Every tool this application resolves, with the probes behind each one.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainSnapshot {
    /// One entry per [`Tool::ALL`], in that order.
    pub tools: Vec<ToolState>,
    /// Whether the managed directory participates in resolution.
    pub managed_enabled: bool,
    /// Managed directory in use, when one is configured.
    pub managed_dir: Option<PathBuf>,
    /// When the snapshot was captured, RFC 3339 in UTC.
    pub captured_at: String,
}

impl ToolchainSnapshot {
    /// The state of one tool.
    #[must_use]
    pub fn state(&self, tool: Tool) -> Option<&ToolState> {
        self.tools.iter().find(|state| state.tool == tool)
    }

    /// The binding of one tool, when it resolved.
    #[must_use]
    pub fn binding(&self, tool: Tool) -> Option<&ToolBinding> {
        self.state(tool).and_then(ToolState::binding)
    }

    /// Whether the two tools a run cannot do without are ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        [Tool::Adb, Tool::Frida]
            .into_iter()
            .all(|tool| self.binding(tool).is_some())
    }
}

/// How the ladder is configured.
#[derive(Debug, Clone)]
pub struct ToolchainConfig {
    /// Explicit per-tool overrides; a set override is authoritative.
    pub overrides: BTreeMap<Tool, PathBuf>,
    /// Managed directory, replacing the cache default when set.
    pub managed_dir: Option<PathBuf>,
    /// Whether the managed directory participates in resolution at all.
    pub managed_enabled: bool,
    /// Mirror artifact downloads are fetched from.
    pub mirror_base_url: String,
    /// Explicit proxy for downloads; empty means "use the system proxy".
    pub proxy_url: String,
    /// Deadline for one version probe.
    pub probe_deadline: Duration,
}

impl Default for ToolchainConfig {
    fn default() -> Self {
        Self {
            overrides: BTreeMap::new(),
            managed_dir: None,
            managed_enabled: false,
            mirror_base_url: DEFAULT_MIRROR_BASE_URL.to_owned(),
            proxy_url: String::new(),
            probe_deadline: DEFAULT_PROBE_DEADLINE,
        }
    }
}

impl ToolchainConfig {
    /// Sets the override for `tool`.
    #[must_use]
    pub fn with_override(mut self, tool: Tool, path: impl Into<PathBuf>) -> Self {
        self.overrides.insert(tool, path.into());
        self
    }

    /// Enables the managed directory in resolution.
    #[must_use]
    pub fn with_managed_enabled(mut self, enabled: bool) -> Self {
        self.managed_enabled = enabled;
        self
    }

    /// Points the managed directory at `dir`.
    #[must_use]
    pub fn with_managed_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.managed_dir = Some(dir.into());
        self
    }

    /// Points artifact downloads at `base`.
    #[must_use]
    pub fn with_mirror_base_url(mut self, base: impl Into<String>) -> Self {
        self.mirror_base_url = base.into();
        self
    }

    /// Uses `proxy` for artifact downloads instead of the system proxy.
    #[must_use]
    pub fn with_proxy_url(mut self, proxy: impl Into<String>) -> Self {
        self.proxy_url = proxy.into();
        self
    }

    /// Sets the deadline for one version probe.
    #[must_use]
    pub fn with_probe_deadline(mut self, deadline: Duration) -> Self {
        self.probe_deadline = deadline;
        self
    }

    /// The override configured for `tool`.
    #[must_use]
    pub fn override_for(&self, tool: Tool) -> Option<&Path> {
        self.overrides.get(&tool).map(PathBuf::as_path)
    }
}

/// The resolver, the managed installer, and the server cache entry point.
///
/// Resolution is cached per tool for the life of the cache; [`Toolchain::invalidate`]
/// (and therefore [`Toolchain::set_override`] and [`Toolchain::prepare`]) drops
/// it, so a changed environment or a new managed install is visible at once
/// without paying for a probe on every read.
pub struct Toolchain {
    platform: Arc<dyn Platform>,
    transport: Mutex<Arc<dyn HttpTransport>>,
    sink: Arc<dyn EventSink>,
    /// Whether `transport` is the client this resolver builds from its own
    /// configuration, rather than one a caller injected. An injected transport
    /// is authoritative: [`Toolchain::configure`] never replaces it.
    owns_transport: bool,
    config: Mutex<ToolchainConfig>,
    cache: Mutex<Option<BTreeMap<Tool, ToolState>>>,
}

impl Toolchain {
    /// Builds a resolver with no download transport and no event sink.
    ///
    /// Artifact calls fail with [`ErrorCode::DownloadFailed`] until
    /// [`Toolchain::with_transport`] supplies one, which keeps a headless or
    /// offline build honest instead of reaching for the network by accident.
    #[must_use]
    pub fn new(platform: Arc<dyn Platform>, config: ToolchainConfig) -> Self {
        Self {
            platform,
            transport: Mutex::new(Arc::new(OfflineTransport)),
            sink: Arc::new(NoopEventSink),
            owns_transport: false,
            config: Mutex::new(config),
            cache: Mutex::new(None),
        }
    }

    /// Builds the resolver the desktop shell runs: a `reqwest` transport that
    /// honours the configured proxy, and the supplied event sink.
    ///
    /// The client belongs to the resolver, so a later
    /// [`Toolchain::configure`] rebuilds it when the proxy changes.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the proxy URL or the TLS backend
    /// cannot be initialised.
    pub fn production(
        platform: Arc<dyn Platform>,
        config: ToolchainConfig,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self, AppError> {
        let transport = ReqwestTransport::new(configured_proxy(&config.proxy_url))?;

        Ok(Self {
            platform,
            transport: Mutex::new(Arc::new(transport)),
            sink,
            owns_transport: true,
            config: Mutex::new(config),
            cache: Mutex::new(None),
        })
    }

    /// Injects `transport` for artifact downloads.
    ///
    /// A test or a headless tool supplies its own transport; the resolver then
    /// never replaces it, not even when the configuration changes.
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn HttpTransport>) -> Self {
        self.transport = Mutex::new(transport);
        self.owns_transport = false;
        self
    }

    /// Reports downloads and installs through `sink`.
    #[must_use]
    pub fn with_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.sink = sink;
        self
    }

    /// The platform this resolver reads paths and environment from.
    #[must_use]
    pub fn platform(&self) -> &Arc<dyn Platform> {
        &self.platform
    }

    /// A copy of the current configuration.
    #[must_use]
    pub fn config(&self) -> ToolchainConfig {
        lock(&self.config).clone()
    }

    /// Replaces the configuration and drops every cached resolution.
    ///
    /// A production transport is rebuilt from the new configuration, so a proxy
    /// change takes effect without a restart; an injected transport is left
    /// alone. Nothing is committed when the new proxy URL is unusable.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the configured proxy URL is invalid.
    pub fn configure(&self, config: ToolchainConfig) -> Result<(), AppError> {
        if self.owns_transport {
            let transport = ReqwestTransport::new(configured_proxy(&config.proxy_url))?;
            *lock(&self.transport) = Arc::new(transport);
        }

        *lock(&self.config) = config;
        self.invalidate();

        Ok(())
    }

    /// The transport artifact downloads go through, as configured right now.
    fn transport(&self) -> Arc<dyn HttpTransport> {
        Arc::clone(&*lock(&self.transport))
    }

    /// Sets or clears the override for one tool and drops the cached resolution.
    ///
    /// A cleared override returns the tool to the system-first ladder.
    pub fn set_override(&self, tool: Tool, path: Option<PathBuf>) {
        {
            let mut config = lock(&self.config);
            match path {
                Some(path) => {
                    config.overrides.insert(tool, path);
                }
                None => {
                    config.overrides.remove(&tool);
                }
            }
        }

        self.invalidate();
    }

    /// Drops every cached resolution, so the next read probes again.
    pub fn invalidate(&self) {
        *lock(&self.cache) = None;
    }

    /// The managed directory the resolver installs into and reads from.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when no cache directory is available and no
    /// managed directory is configured.
    pub fn managed_root(&self) -> Result<PathBuf, AppError> {
        match self.config().managed_dir {
            Some(dir) => Ok(dir),
            None => Ok(self
                .platform
                .cache_dir()?
                .join(TOOLCHAIN_DIR)
                .join(MANAGED_DIR)),
        }
    }

    /// Resolves `tool` through the full ladder.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ToolchainProbeFailed`] when a custom override is set but
    /// unusable, and [`ErrorCode::ToolchainMissing`] when no candidate resolves.
    pub fn resolve(&self, tool: Tool) -> Result<ToolBinding, AppError> {
        self.state(tool).into_result()
    }

    /// Resolves `tool` and keeps the attempts for display.
    #[must_use]
    pub fn state(&self, tool: Tool) -> ToolState {
        if let Some(cached) = self.cached(tool) {
            return cached;
        }

        let state = self.probe_tool(tool);
        lock(&self.cache)
            .get_or_insert_with(BTreeMap::new)
            .insert(tool, state.clone());

        state
    }

    /// Resolves every tool and returns the snapshot the UI renders.
    #[must_use]
    pub fn snapshot(&self) -> ToolchainSnapshot {
        let config = self.config();

        Self::snapshot_of(
            Tool::ALL.into_iter().map(|tool| self.state(tool)).collect(),
            &config,
        )
    }

    /// Installs one archive into the managed directory and activates it.
    ///
    /// Preparing installs; it never changes the ladder. Whether the managed
    /// directory participates is the caller's configuration decision, so an
    /// explicit install cannot silently redirect a tool that the user pinned to
    /// the system.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the archive cannot be fetched or
    /// unpacked, [`ErrorCode::ChecksumMismatch`] when its digest is missing or
    /// wrong, and [`ErrorCode::ToolchainProbeFailed`] when the extracted tool
    /// cannot answer a version probe.
    pub fn prepare(&self, request: &PrepareRequest) -> Result<PreparedTool, AppError> {
        let managed_root = self.managed_root()?;
        let deadline = self.config().probe_deadline;

        let prepared = managed::prepare(
            self.platform.as_ref(),
            self.transport().as_ref(),
            self.sink.as_ref(),
            &managed_root,
            deadline,
            request,
        )?;
        self.invalidate();

        Ok(prepared)
    }

    /// The single-ABI server cache, configured from this toolchain.
    #[must_use]
    pub fn server(&self) -> ServerCache {
        ServerCache::new(
            Arc::clone(&self.platform),
            self.transport(),
            Arc::clone(&self.sink),
            self.config().mirror_base_url,
        )
    }

    fn cached(&self, tool: Tool) -> Option<ToolState> {
        lock(&self.cache)
            .as_ref()
            .and_then(|cache| cache.get(&tool).cloned())
    }

    fn snapshot_of(tools: Vec<ToolState>, config: &ToolchainConfig) -> ToolchainSnapshot {
        ToolchainSnapshot {
            tools,
            managed_enabled: config.managed_enabled,
            managed_dir: config.managed_dir.clone(),
            captured_at: timestamp_now(),
        }
    }

    /// Walks the ladder for one tool and returns the first binding.
    fn probe_tool(&self, tool: Tool) -> ToolState {
        let config = self.config();
        let mut attempts = Vec::new();

        if let Some(path) = config.override_for(tool) {
            let path = path.to_path_buf();

            return match self.probe_path(tool, ToolSource::Custom, &path, &mut attempts) {
                Some(binding) => ToolState::ready(binding, attempts),
                None => {
                    let error = self.override_error(tool, &path, &attempts);
                    ToolState::failed(tool, error, attempts)
                }
            };
        }

        // `frida-ps` ships beside `frida` in the same Scripts/bin directory and
        // has no separate override control in Settings. When `frida` is pinned
        // to a custom path (e.g. a Frida 17 venv while PATH still holds 16.x),
        // probe the sibling directory first so `frida-ps` moves with `frida`.
        if tool == Tool::FridaPs {
            if let Some(frida_dir) = config
                .override_for(Tool::Frida)
                .and_then(|path| path.parent())
                .filter(|dir| !dir.as_os_str().is_empty())
            {
                let dir = frida_dir.to_path_buf();
                if let Some(sibling) = self
                    .platform
                    .find_in(std::slice::from_ref(&dir), tool.name())
                {
                    if let Some(binding) =
                        self.probe_path(tool, ToolSource::Custom, &sibling, &mut attempts)
                    {
                        return ToolState::ready(binding, attempts);
                    }
                } else {
                    attempts.push(ProbeAttempt {
                        source: ToolSource::Custom,
                        path: Some(dir),
                        failure: ProbeFailure::NotFound,
                    });
                }
            }
        }

        for (source, candidate) in self.ladder(tool, &config) {
            let found = match candidate {
                Candidate::PathLookup => {
                    let found = self.platform.find_on_path(tool.name());
                    if found.is_none() {
                        attempts.push(ProbeAttempt {
                            source,
                            path: None,
                            failure: ProbeFailure::NotFound,
                        });
                    }
                    found
                }
                Candidate::Directory(directory) => {
                    let found = self
                        .platform
                        .find_in(std::slice::from_ref(&directory), tool.name());
                    if found.is_none() {
                        attempts.push(ProbeAttempt {
                            source,
                            path: Some(directory),
                            failure: ProbeFailure::NotFound,
                        });
                    }
                    found
                }
                Candidate::File(path) => Some(path),
            };

            let Some(path) = found else {
                continue;
            };

            if let Some(binding) = self.probe_path(tool, source, &path, &mut attempts) {
                return ToolState::ready(binding, attempts);
            }
        }

        let error = missing_error(tool, &attempts);
        ToolState::failed(tool, error, attempts)
    }

    /// Builds the ladder, highest priority first.
    fn ladder(&self, tool: Tool, config: &ToolchainConfig) -> Vec<(ToolSource, Candidate)> {
        let mut ladder = vec![(ToolSource::Path, Candidate::PathLookup)];

        if let Some(prefix) = self.platform.env_var("VIRTUAL_ENV") {
            ladder.extend(bin_candidates(
                self.platform.as_ref(),
                ToolSource::Venv,
                Path::new(&prefix),
            ));
        }
        if let Some(prefix) = self.platform.env_var("CONDA_PREFIX") {
            ladder.extend(bin_candidates(
                self.platform.as_ref(),
                ToolSource::Conda,
                Path::new(&prefix),
            ));
        }
        for directory in self.pipx_bin_dirs() {
            ladder.push((ToolSource::Pipx, Candidate::Directory(directory)));
        }
        ladder.extend(self.managed_candidates(tool, config));

        ladder
    }

    /// pipx keeps its shims in an explicit bin directory, in a per-`PIPX_HOME`
    /// `bin`, and — for a default install — in the user's `~/.local/bin`.
    fn pipx_bin_dirs(&self) -> Vec<PathBuf> {
        let mut directories = Vec::new();
        if let Some(directory) = self.platform.env_var("PIPX_BIN_DIR") {
            directories.push(PathBuf::from(directory.trim()));
        }
        if let Some(home) = self.platform.env_var("PIPX_HOME") {
            directories.push(PathBuf::from(home.trim()).join("bin"));
        }
        if let Ok(home) = self.platform.home_dir() {
            directories.push(home.join(".local").join("bin"));
        }

        directories.retain(|directory| !directory.as_os_str().is_empty());
        dedupe(directories)
    }

    /// Managed candidates, newest version first. Empty unless the user opted in
    /// or named a directory: a managed install is never discovered by accident.
    fn managed_candidates(
        &self,
        tool: Tool,
        config: &ToolchainConfig,
    ) -> Vec<(ToolSource, Candidate)> {
        if !config.managed_enabled && config.managed_dir.is_none() {
            return Vec::new();
        }

        let Ok(root) = self.managed_root() else {
            return Vec::new();
        };
        let tool_root = root.join(tool.name());
        let Ok(entries) = fs::read_dir(&tool_root) else {
            return vec![(ToolSource::Managed, Candidate::Directory(tool_root))];
        };

        let mut versions: Vec<(Version, PathBuf)> = entries
            .flatten()
            .filter_map(|entry| {
                let path = entry.path();
                let name = path.file_name()?.to_str()?;
                let version = Version::parse(name)?;

                path.is_dir().then_some((version, path))
            })
            .collect();
        versions.sort_by(|left, right| right.0.cmp(&left.0));

        if versions.is_empty() {
            return vec![(ToolSource::Managed, Candidate::Directory(tool_root))];
        }

        let mut candidates = Vec::new();
        for (_, directory) in versions {
            match managed::installed_executable(&directory) {
                Some(executable) => {
                    candidates.push((ToolSource::Managed, Candidate::File(executable)));
                }
                None => {
                    let mut searched = vec![
                        directory.clone(),
                        directory.join("bin"),
                        directory.join("platform-tools"),
                        directory.join("tools"),
                    ];
                    searched.retain(|path| path.is_dir());
                    candidates.extend(
                        searched
                            .into_iter()
                            .map(|path| (ToolSource::Managed, Candidate::Directory(path))),
                    );
                }
            }
        }

        candidates
    }

    /// Probes one candidate and records why it was rejected.
    fn probe_path(
        &self,
        tool: Tool,
        source: ToolSource,
        path: &Path,
        attempts: &mut Vec<ProbeAttempt>,
    ) -> Option<ToolBinding> {
        let failure = if !path.exists() {
            ProbeFailure::NotFound
        } else if !self.platform.is_executable(path) {
            ProbeFailure::NotExecutable
        } else {
            match probe_version(
                self.platform.as_ref(),
                path,
                tool,
                self.config().probe_deadline,
            ) {
                Ok(version) => {
                    return Some(ToolBinding {
                        tool,
                        path: path.to_path_buf(),
                        version,
                        source,
                    })
                }
                Err(failure) => failure,
            }
        };

        attempts.push(ProbeAttempt {
            source,
            path: Some(path.to_path_buf()),
            failure,
        });

        None
    }

    /// The hard error an unusable override produces: never a fall-through.
    fn override_error(&self, tool: Tool, path: &Path, attempts: &[ProbeAttempt]) -> AppError {
        let reason = attempts
            .last()
            .map(|attempt| attempt.failure.describe())
            .unwrap_or_else(|| "the path is not usable".to_owned());

        AppError::new(
            ErrorCode::ToolchainProbeFailed,
            format!("The custom {} path is not usable", tool.name()),
        )
        .with_detail(format!("{}: {reason}", path.display()))
        .with_recovery(RecoveryAction::new(RecoveryKind::ResetOverride).with_target(tool.name()))
    }
}

impl fmt::Debug for Toolchain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Toolchain")
            .field("config", &self.config())
            .finish_non_exhaustive()
    }
}

/// One rung of the ladder, before it is resolved to a path.
enum Candidate {
    /// Look the bare tool name up on `PATH`.
    PathLookup,
    /// Look the bare tool name up inside one directory.
    Directory(PathBuf),
    /// Probe one exact file.
    File(PathBuf),
}

/// The executable directories an interpreter prefix carries, in platform order.
fn bin_candidates(
    platform: &dyn Platform,
    source: ToolSource,
    prefix: &Path,
) -> Vec<(ToolSource, Candidate)> {
    platform
        .environment_bin_dirs()
        .iter()
        .map(|directory| (source, Candidate::Directory(prefix.join(directory))))
        .collect()
}

fn dedupe(directories: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut unique: Vec<PathBuf> = Vec::with_capacity(directories.len());
    for directory in directories {
        if !unique.contains(&directory) {
            unique.push(directory);
        }
    }

    unique
}

/// The typed "nothing resolved" error, listing every candidate probed.
fn missing_error(tool: Tool, attempts: &[ProbeAttempt]) -> AppError {
    AppError::new(
        ErrorCode::ToolchainMissing,
        format!("{} was not found on this host", tool.name()),
    )
    .with_detail(describe_attempts(attempts))
    .with_recovery(RecoveryAction::new(RecoveryKind::OpenSettings).with_target(tool.name()))
}

fn describe_attempts(attempts: &[ProbeAttempt]) -> String {
    if attempts.is_empty() {
        return "no resolution source was available".to_owned();
    }

    attempts
        .iter()
        .map(|attempt| match &attempt.path {
            Some(path) => format!(
                "{} {}: {}",
                attempt.source.as_str(),
                path.display(),
                attempt.failure.describe()
            ),
            None => format!(
                "{}: {}",
                attempt.source.as_str(),
                attempt.failure.describe()
            ),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Runs `tool`'s version probe and reads the version out of its output.
fn probe_version(
    platform: &dyn Platform,
    path: &Path,
    tool: Tool,
    deadline: Duration,
) -> Result<Version, ProbeFailure> {
    let output = run_probe(platform, path, tool.probe_args(), deadline)?;

    Version::parse(&output.stdout)
        .or_else(|| Version::parse(&output.stderr))
        .ok_or_else(|| ProbeFailure::NoVersion(output.summary()))
}

/// What one probe wrote, capped so a chatty binary cannot exhaust memory.
struct ProbeOutput {
    stdout: String,
    stderr: String,
}

impl ProbeOutput {
    /// The first non-empty line of either stream, for an attempt's detail.
    fn summary(&self) -> String {
        let line = self
            .stdout
            .lines()
            .chain(self.stderr.lines())
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");

        line.chars().take(PROBE_SUMMARY_CHARS).collect()
    }
}

/// Spawns the probe under a strict deadline and stops its whole tree on expiry.
fn run_probe(
    platform: &dyn Platform,
    program: &Path,
    args: &[&str],
    deadline: Duration,
) -> Result<ProbeOutput, ProbeFailure> {
    let mut command = platform.command(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|error| ProbeFailure::ProbeFailed(format!("could not start: {error}")))?;

    // The reader threads drain both pipes, so a probe that writes more than the
    // cap cannot block on a full pipe while the parent waits for its exit.
    let stdout = child.stdout.take().map(spawn_reader);
    let stderr = child.stderr.take().map(spawn_reader);
    let expires_at = Instant::now() + deadline;

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= expires_at {
                    stop(platform, &mut child);

                    return Err(ProbeFailure::ProbeFailed(format!(
                        "it did not answer within {} ms",
                        deadline.as_millis()
                    )));
                }
                std::thread::sleep(PROBE_POLL_INTERVAL);
            }
            Err(error) => {
                stop(platform, &mut child);

                return Err(ProbeFailure::ProbeFailed(format!(
                    "it could not be waited for: {error}"
                )));
            }
        }
    };

    let output = ProbeOutput {
        stdout: join_reader(stdout),
        stderr: join_reader(stderr),
    };

    if status.success() {
        return Ok(output);
    }

    let reason = match status.code() {
        Some(code) => format!("it exited with code {code}"),
        None => "it was terminated by a signal".to_owned(),
    };
    let summary = output.summary();

    Err(ProbeFailure::ProbeFailed(if summary.is_empty() {
        reason
    } else {
        format!("{reason}: {summary}")
    }))
}

/// Terminates a probe that overran its deadline; the platform adapter reaps it.
fn stop(platform: &dyn Platform, child: &mut std::process::Child) {
    let _ = platform.terminate_tree(child);
}

fn spawn_reader(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut collected = Vec::new();
        let mut buffer = [0_u8; 1024];

        loop {
            match pipe.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    let room = PROBE_OUTPUT_CAP.saturating_sub(collected.len());
                    collected.extend_from_slice(&buffer[..read.min(room)]);
                }
                Err(_) => break,
            }
        }

        String::from_utf8_lossy(&collected).into_owned()
    })
}

fn join_reader(handle: Option<std::thread::JoinHandle<String>>) -> String {
    handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default()
}

/// The current UTC time as RFC 3339 with millisecond precision.
fn timestamp_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The configured proxy, or `None` for the system proxy.
fn configured_proxy(proxy_url: &str) -> Option<&str> {
    let proxy = proxy_url.trim();

    (!proxy.is_empty()).then_some(proxy)
}

/// The transport a resolver without downloads uses.
struct OfflineTransport;

impl HttpTransport for OfflineTransport {
    fn download(
        &self,
        url: &str,
        _sink: &mut dyn std::io::Write,
        _progress: &mut dyn FnMut(u64, Option<u64>),
    ) -> Result<(), AppError> {
        Err(AppError::new(
            ErrorCode::DownloadFailed,
            "No download transport is configured",
        )
        .with_detail(format!("refusing to fetch {url} without a transport")))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
