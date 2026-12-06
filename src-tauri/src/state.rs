//! The wired workbench: every M1 deep module, built once at startup.
//!
//! Commands never construct a collaborator and never reach for the filesystem or
//! a process directly (docs/ARCHITECTURE.md §4.11). They read the handles below,
//! call one core method, and map the result onto a DTO. That is why this module
//! exists: the wiring is written once, in one place, and a command holds no
//! configuration of its own.
//!
//! Startup is deliberately quiet: it loads settings, applies the saved
//! overrides, mirror, proxy, and managed directory to the resolver, and starts
//! **no** child process. Nothing touches a device until the user asks.

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use crate::bridge::LogBridge;
use crate::core::adb::Adb;
use crate::core::codeshare::{
    CodeShare, HttpTransport as ShareTransport, ReqwestTransport as ShareTransportProduction,
};
use crate::core::diagnostics::{Diagnostics, LogBuffer};
use crate::core::frida::Frida;
use crate::core::mcp::{McpConfig, McpDeps, McpServer, SaveSettings};
use crate::core::operations::Operations;
use crate::core::preflight::Preflight;
use crate::core::storage::{Settings, Storage, Theme};
use crate::core::toolchain::{Tool, Toolchain, ToolchainConfig, ToolchainSnapshot};
use crate::core::updater::Updater;
use crate::error::AppError;
use crate::events::{EventSink, LogLevel};
use crate::platform::Platform;

/// Directory the CodeShare cache lives in, under the platform cache root.
const CODESHARE_CACHE_DIR: &str = "codeshare";

/// Log source for the preferences this module writes.
const SETTINGS_SOURCE: &str = "settings";

/// The marker the UI sends in place of a secret it did not round-trip.
const REDACTED_SECRET: &str = "[redacted]";

/// The window-theme hook the shell registers, and every settings write fires.
///
/// A theme is a preference the shell applies to the OS title bar, not a value it
/// reads back, so the state owns one callback instead of the shell polling for
/// changes. It is empty until [`AppState::set_theme_sync`] registers one, which
/// is what keeps a test that builds state — and never opens a window — working
/// with the same constructor production uses.
#[derive(Default)]
pub struct ThemeSync {
    callback: RwLock<Option<ThemeCallback>>,
}

/// The callback a [`ThemeSync`] holds.
type ThemeCallback = Arc<dyn Fn(Theme) + Send + Sync>;

impl ThemeSync {
    /// Registers the callback every future save calls with the saved theme.
    pub fn set(&self, callback: ThemeCallback) {
        let mut slot = self
            .callback
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = Some(callback);
    }

    /// Applies `theme` through the registered callback, when there is one.
    ///
    /// Best effort by design: the theme is already persisted at this point, and
    /// a window that cannot be re-themed (closed, or a headless test build) must
    /// not turn a successful save into a failure.
    pub fn apply(&self, theme: Theme) {
        let callback = self
            .callback
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        if let Some(callback) = callback {
            callback(theme);
        }
    }
}

/// Every collaborator the IPC commands delegate to.
///
/// One instance lives in Tauri's managed state for the life of the process, so a
/// store, a session registry, and a log ring are each created exactly once.
///
/// [`AppState::production`] is the only constructor the shell uses. A test that
/// needs a scripted device composes the same fields from fakes instead — see
/// `test_support::fakes` — because injecting a fake `adb` executor is a test
/// concern, not a knob the product should carry.
pub struct AppState {
    /// The OS seam, shared with the bundle writer and the stores.
    pub platform: Arc<dyn Platform>,
    /// Profiles, settings, the script library, and the trust store.
    pub storage: Arc<Storage>,
    /// Tool resolution, managed installs, and the single-ABI server cache.
    pub toolchain: Arc<Toolchain>,
    /// Device transport: devices, apps, processes, and `frida-server`.
    pub adb: Arc<Adb>,
    /// The concurrent session engine.
    pub frida: Arc<Frida>,
    /// The seven pre-flight checks and their repairs.
    pub preflight: Arc<Preflight>,
    /// The eighteen allowlisted Ctrl+K palette operations.
    pub operations: Arc<Operations>,
    /// The redacting log ring and the support-bundle writer.
    pub diagnostics: Arc<Diagnostics>,
    /// The CodeShare client, which shares the trust store with storage.
    pub codeshare: Arc<CodeShare>,
    /// The built-in MCP server. Built here, started by the shell.
    pub mcp: Arc<McpServer>,
    /// The online updater: check, download, verify, launch.
    pub updater: Arc<Updater>,
    /// The window-theme hook the shell registers; empty in a headless test.
    theme_sync: Arc<ThemeSync>,
}

impl AppState {
    /// Builds the state the desktop shell runs.
    ///
    /// `emit` is the terminal sink: the webview, in production. Log lines are
    /// routed through the shared [`LogBuffer`] before they reach it, so redaction
    /// and classification cannot be skipped by a module that logs.
    ///
    /// # Errors
    ///
    /// [`crate::error::ErrorCode::StorageCorrupt`] or
    /// [`crate::error::ErrorCode::StorageIo`] when a store cannot be opened, and
    /// [`crate::error::ErrorCode::DownloadFailed`] when the configured proxy or
    /// the TLS backend cannot be initialised.
    pub fn production(
        platform: Arc<dyn Platform>,
        emit: Arc<dyn EventSink>,
    ) -> Result<Self, AppError> {
        let storage = Arc::new(Storage::open(Arc::clone(&platform))?);
        let settings = storage.settings().get();

        // The ring and its bridge come first: every module below — the resolver
        // included — is wired to the bridge, so nothing can emit an unredacted,
        // unclassified line by holding a different sink.
        let logs = Arc::new(LogBuffer::new(Arc::clone(&emit)));
        let sink: Arc<dyn EventSink> =
            Arc::new(LogBridge::new(Arc::clone(&logs), Arc::clone(&emit)));

        let toolchain = Arc::new(Toolchain::production(
            Arc::clone(&platform),
            toolchain_config(&settings),
            Arc::clone(&sink),
        )?);
        // The CodeShare client is pinned to the public origin and follows the
        // operating system's proxy; there is no explicit proxy setting for it.
        let share = Arc::new(ShareTransportProduction::new(
            crate::core::codeshare::DEFAULT_BASE_URL,
        )?);

        Self::assemble(platform, storage, toolchain, share, logs, sink)
    }

    fn assemble(
        platform: Arc<dyn Platform>,
        storage: Arc<Storage>,
        toolchain: Arc<Toolchain>,
        share: Arc<dyn ShareTransport>,
        logs: Arc<LogBuffer>,
        sink: Arc<dyn EventSink>,
    ) -> Result<Self, AppError> {
        let adb = Arc::new(Adb::production(Arc::clone(&toolchain), Arc::clone(&sink)));
        let frida = Arc::new(Frida::production(Arc::clone(&toolchain), Arc::clone(&sink)));
        let theme_sync = Arc::new(ThemeSync::default());
        let preflight = Arc::new(Preflight::new(Arc::clone(&adb), Arc::clone(&toolchain)));
        let diagnostics = Arc::new(Diagnostics::with_logs(Arc::clone(&platform), logs));
        let updater = Arc::new(Updater::new(Arc::clone(&platform), Arc::clone(&sink))?);
        // A saved proxy covers the updater too, and building its client here is
        // what validates the value before the workbench opens — the same rule the
        // resolver applies to its own client.
        updater.set_proxy(&storage.settings().get().proxy_url)?;
        let operations = Arc::new(Operations::new(
            Arc::clone(&adb),
            Arc::clone(&toolchain),
            Arc::clone(&preflight),
            Arc::clone(&diagnostics),
        ));
        let codeshare = Arc::new(CodeShare::new(
            share,
            storage.trust_store(),
            platform.cache_dir()?.join(CODESHARE_CACHE_DIR),
        ));

        // A first launch has no bearer token. Mint one and persist it before the
        // server exists, so the endpoint an agent is configured with keeps the
        // same token across restarts instead of silently rotating on every launch.
        // A failed write is not fatal: the workbench still opens, and the token in
        // memory is registered as a secret either way.
        let mut settings = storage.settings().get();
        if settings.mcp.auth_token.trim().is_empty() {
            settings.mcp.auth_token = McpServer::generate_token();
            if let Err(error) =
                persist_settings(&storage, &toolchain, &diagnostics, &theme_sync, &settings)
            {
                diagnostics.logs().push(
                    LogLevel::Warn,
                    SETTINGS_SOURCE,
                    &format!(
                        "the built-in MCP token could not be persisted: {}",
                        error.message
                    ),
                );
            }
        }

        // The server is constructed, not started: binding a port is the shell's
        // decision (see `lib.rs`), so a test that builds state never occupies one.
        let mcp = Arc::new(McpServer::new(
            McpDeps {
                storage: Arc::clone(&storage),
                toolchain: Arc::clone(&toolchain),
                adb: Arc::clone(&adb),
                frida: Arc::clone(&frida),
                preflight: Arc::clone(&preflight),
                operations: Arc::clone(&operations),
                diagnostics: Arc::clone(&diagnostics),
                codeshare: Arc::clone(&codeshare),
                app_version: env!("CARGO_PKG_VERSION").to_owned(),
                frida_target_version: crate::frida_target_version().to_owned(),
                save_settings: settings_persister(&storage, &toolchain, &diagnostics, &theme_sync),
            },
            McpConfig::from_settings(&settings),
        ));

        let state = Self {
            platform,
            storage,
            toolchain,
            adb,
            frida,
            preflight,
            operations,
            diagnostics,
            codeshare,
            mcp,
            updater,
            theme_sync,
        };
        // A tool path the user chose is an absolute local path: it must be
        // redacted out of every log line and bundle, including the first one.
        state.register_override_secrets(&state.settings());

        Ok(state)
    }

    /// Registers the callback that re-themes the native window title bar.
    ///
    /// The shell owns the window, so it hands the state a closure instead of the
    /// state reaching into Tauri: `AppState::production` therefore stays buildable
    /// in a test that has no window.
    pub fn set_theme_sync(&self, callback: Arc<dyn Fn(Theme) + Send + Sync>) {
        self.theme_sync.set(callback);
    }

    /// The preferences that are in force right now.
    #[must_use]
    pub fn settings(&self) -> Settings {
        self.storage.settings().get()
    }

    /// Persists `settings` and applies everything the resolver reads.
    ///
    /// The order is the point: the candidate is normalised, then **applied to the
    /// resolver**, then written. A proxy URL that cannot build a client is
    /// therefore rejected before it reaches `settings.json` — otherwise one bad
    /// value would be persisted and fail every later startup. If the write itself
    /// fails, the previous resolver configuration is restored, so memory and disk
    /// never disagree about what is in force.
    ///
    /// A payload that carries no MCP token keeps the token in force instead of
    /// clearing it: the UI does not round-trip the secret, and an agent that is
    /// already configured must not be locked out by an unrelated save.
    ///
    /// # Errors
    ///
    /// [`crate::error::ErrorCode::DownloadFailed`] when the proxy URL is unusable
    /// (nothing is written), and [`crate::error::ErrorCode::StorageIo`] when the
    /// file cannot be written (the previous configuration is restored).
    pub fn save_settings(&self, settings: &Settings) -> Result<Settings, AppError> {
        let mut candidate = settings.clone();
        if candidate.mcp.auth_token.trim().is_empty() {
            let current = self.settings().mcp.auth_token;
            candidate.mcp.auth_token = if current.trim().is_empty() {
                McpServer::generate_token()
            } else {
                current
            };
        }

        // The UI does not round-trip the remote token either: the marker keeps the
        // stored secret, while an explicit empty string is how a user clears it.
        if candidate.connection.token.trim() == REDACTED_SECRET {
            candidate.connection.token = self.settings().connection.token;
        }

        // The updater follows the same proxy as the resolver, and it is rebuilt
        // before the write so an unusable URL is refused while nothing has been
        // persisted yet. A failed write restores the proxy that is still on disk.
        let previous_proxy = self.settings().proxy_url;
        self.updater.set_proxy(&candidate.proxy_url)?;

        let saved = match persist_settings(
            &self.storage,
            &self.toolchain,
            &self.diagnostics,
            &self.theme_sync,
            &candidate,
        ) {
            Ok(saved) => saved,
            Err(error) => {
                let _ = self.updater.set_proxy(&previous_proxy);
                return Err(error);
            }
        };

        // The listener reads its policy per request, so a saved token takes effect
        // without a restart and without a second write.
        self.mcp
            .update_auth(saved.mcp.require_auth, saved.mcp.auth_token.clone());

        Ok(saved)
    }

    /// Registers the values the log can never print.
    fn register_override_secrets(&self, settings: &Settings) {
        register_secrets(&self.diagnostics, settings);

        // The token the listener actually enforces: it is minted whenever the
        // stored one is blank, so reading it back from the server is the only
        // way to be sure the secret in force is the secret scrubbed.
        let live = self.mcp.status().auth_token;
        if !live.is_empty() {
            self.diagnostics.register_secret(live);
        }
    }

    /// Sets or clears the explicit path for one tool, and remembers it.
    ///
    /// Persisting here rather than in the forwarding layer means the override the
    /// user picked survives a restart, which is what the "reset override"
    /// recovery action implies.
    ///
    /// # Errors
    ///
    /// [`crate::error::ErrorCode::ParamsInvalid`] for a tool that cannot be
    /// overridden, and the [`AppState::save_settings`] failures.
    pub fn set_tool_override(
        &self,
        tool: Tool,
        path: Option<PathBuf>,
    ) -> Result<ToolchainSnapshot, AppError> {
        let mut settings = self.settings();
        let value = path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .filter(|path| !path.trim().is_empty());

        match tool {
            Tool::Adb => settings.toolchain.adb_override = value,
            Tool::Frida => settings.toolchain.frida_override = value,
            Tool::FridaPs => {
                return Err(AppError::new(
                    crate::error::ErrorCode::ParamsInvalid,
                    "Only adb and frida can be overridden",
                ))
            }
        }

        // `save_settings` already applied the new overrides through
        // `Toolchain::configure`, which invalidates the resolution cache; setting
        // them again here would be a second, redundant write path.
        self.save_settings(&settings)?;

        Ok(self.toolchain.snapshot())
    }

    /// The desktop CLI version a server artifact must match.
    ///
    /// # Errors
    ///
    /// [`crate::error::ErrorCode::ToolchainMissing`] when the CLI does not resolve.
    pub fn frida_version(&self) -> Result<String, AppError> {
        Ok(self
            .toolchain
            .resolve(Tool::Frida)?
            .version
            .raw()
            .to_owned())
    }

    /// The bounded, redacting application log.
    #[must_use]
    pub fn logs(&self) -> &LogBuffer {
        self.diagnostics.logs()
    }
}

/// The resolver configuration a stored [`Settings`] describes.
fn toolchain_config(settings: &Settings) -> ToolchainConfig {
    let mut config = ToolchainConfig::default().with_proxy_url(settings.proxy_url.clone());

    for (tool, path) in [
        (Tool::Adb, settings.toolchain.adb_override.as_deref()),
        (Tool::Frida, settings.toolchain.frida_override.as_deref()),
    ] {
        if let Some(path) = path.map(str::trim).filter(|path| !path.is_empty()) {
            config = config.with_override(tool, path);
        }
    }

    let mirror = settings.mirror_base_url.trim();
    if !mirror.is_empty() {
        config = config.with_mirror_base_url(mirror);
    }

    let managed = settings.managed_dir.trim();
    if !managed.is_empty() {
        config = config.with_managed_dir(managed).with_managed_enabled(true);
    }

    config
}

/// The one settings write path: normalise, apply to the resolver, then write.
///
/// Shared by [`AppState::save_settings`] and by the MCP `update_settings` tool, so
/// an agent's save cannot skip the validation a UI save performs — and so a bad
/// proxy is refused before it reaches `settings.json` either way.
fn persist_settings(
    storage: &Storage,
    toolchain: &Toolchain,
    diagnostics: &Diagnostics,
    theme_sync: &ThemeSync,
    settings: &Settings,
) -> Result<Settings, AppError> {
    let store = storage.settings();
    let candidate = store.preview(settings);
    let previous = toolchain.config();

    toolchain.configure(toolchain_config(&candidate))?;

    match store.save(&candidate) {
        Ok(saved) => {
            register_secrets(diagnostics, &saved);
            // Applied after the write, never before: a save that failed must not
            // leave the window on a theme the next launch will not restore.
            theme_sync.apply(saved.theme);
            Ok(saved)
        }
        Err(error) => {
            // Best effort: the caller must see the write failure, not a rollback
            // failure it cannot act on.
            let _ = toolchain.configure(previous);
            Err(error)
        }
    }
}

/// The `save_settings` callback the MCP server routes through.
fn settings_persister(
    storage: &Arc<Storage>,
    toolchain: &Arc<Toolchain>,
    diagnostics: &Arc<Diagnostics>,
    theme_sync: &Arc<ThemeSync>,
) -> SaveSettings {
    let storage = Arc::clone(storage);
    let toolchain = Arc::clone(toolchain);
    let diagnostics = Arc::clone(diagnostics);
    let theme_sync = Arc::clone(theme_sync);

    Arc::new(move |settings: &Settings| {
        persist_settings(&storage, &toolchain, &diagnostics, &theme_sync, settings)
    })
}

/// Values the log can never print: chosen tool paths and the MCP bearer token.
fn register_secrets(diagnostics: &Diagnostics, settings: &Settings) {
    for path in [
        &settings.toolchain.adb_override,
        &settings.toolchain.frida_override,
    ]
    .into_iter()
    .flatten()
    {
        diagnostics.register_secret(path.trim());
    }

    let token = settings.mcp.auth_token.trim();
    if !token.is_empty() {
        diagnostics.register_secret(token);
    }

    // A remote `frida-server` token is a bearer credential for a session: it is
    // registered whether or not a remote session is running right now, so the
    // first line that could quote it is already scrubbed.
    let remote_token = settings.connection.token.trim();
    if !remote_token.is_empty() {
        diagnostics.register_secret(remote_token);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use super::*;
    use crate::bridge::LogBridge;
    use crate::core::adb::test_support::FakeExecutor;
    use crate::core::codeshare::FakeHttpTransport as CodeShareTransport;
    use crate::core::toolchain::FakeHttpTransport;
    use crate::events::RecordingEventSink;
    use crate::platform::fake::{FakePlatform, ProbeResponse};

    /// What `adb version` reports in these tests.
    pub(crate) const ADB_VERSION: &str = "Android Debug Bridge version 1.0.41";

    /// What `frida --version` reports in these tests.
    pub(crate) const FRIDA_VERSION: &str = "17.16.4";

    /// A wired state plus the fakes it was built from.
    ///
    /// Every handle is shared with the state, so a test can script an answer and
    /// then assert on the exact call the command made.
    pub(crate) struct Fakes {
        pub(crate) state: AppState,
        pub(crate) platform: Arc<FakePlatform>,
        /// The artifact-download transport.
        pub(crate) http: Arc<FakeHttpTransport>,
        /// The CodeShare transport.
        pub(crate) share: Arc<crate::core::codeshare::FakeHttpTransport>,
        pub(crate) executor: Arc<FakeExecutor>,
        pub(crate) emitted: Arc<RecordingEventSink>,
        /// The updater's transport, so a save's proxy hand-off is observable.
        pub(crate) updater_transport: Arc<crate::core::updater::FakeUpdateTransport>,
    }

    /// A state whose `adb` and `frida` resolve from an isolated `PATH`.
    pub(crate) fn fakes() -> Fakes {
        fakes_with(None, Resolver::Offline)
    }

    /// A state whose `frida` is `stub` in place of the version probe script.
    ///
    /// The stub must answer `--version`, because it is registered before the
    /// resolver's first probe: a session test needs one executable that both
    /// resolves and runs.
    pub(crate) fn fakes_with_frida_stub(stub: &str) -> Fakes {
        fakes_with(Some(stub), Resolver::Offline)
    }

    /// A state whose resolver owns its HTTP client, exactly as production does.
    ///
    /// Only this shape can observe proxy validation: an injected transport
    /// short-circuits `Toolchain::configure`, so a bad proxy would pass unnoticed.
    pub(crate) fn fakes_with_owned_transport() -> Fakes {
        fakes_with(None, Resolver::Production)
    }

    /// How the resolver under test obtains its HTTP client.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Resolver {
        /// An injected offline transport: a download fails loudly, never silently.
        Offline,
        /// The production resolver, which builds and validates its own client.
        Production,
    }

    fn fakes_with(frida_stub: Option<&str>, resolver: Resolver) -> Fakes {
        let platform = Arc::new(FakePlatform::new());
        platform.set_probe("adb", ProbeResponse::Ok(ADB_VERSION.to_owned()));
        match frida_stub {
            Some(stub) => {
                let _ = platform.set_command_script("frida", stub);
            }
            None => platform.set_probe("frida", ProbeResponse::Ok(FRIDA_VERSION.to_owned())),
        }
        let adb = platform.write_executable("bin", "adb");
        let _ = platform.write_executable("bin", "frida");
        platform.set_path([adb.parent().expect("the bin directory")]);

        let emitted = Arc::new(RecordingEventSink::new());
        let logs = Arc::new(LogBuffer::new(Arc::clone(&emitted) as Arc<dyn EventSink>));
        let sink: Arc<dyn EventSink> = Arc::new(LogBridge::new(logs.clone(), emitted.clone()));
        let dynamic: Arc<dyn Platform> = platform.clone();

        let http = Arc::new(FakeHttpTransport::new());
        let transport: Arc<dyn crate::core::toolchain::HttpTransport> = http.clone();
        let share_http = Arc::new(CodeShareTransport::new());
        let share: Arc<dyn ShareTransport> = share_http.clone();
        let executor = Arc::new(FakeExecutor::new());
        let theme_sync = Arc::new(ThemeSync::default());
        let storage = Arc::new(Storage::open(Arc::clone(&dynamic)).expect("storage opens"));
        let toolchain = Arc::new(match resolver {
            Resolver::Offline => Toolchain::new(Arc::clone(&dynamic), ToolchainConfig::default())
                .with_transport(Arc::clone(&transport))
                .with_sink(Arc::clone(&sink)),
            Resolver::Production => Toolchain::production(
                Arc::clone(&dynamic),
                ToolchainConfig::default(),
                Arc::clone(&sink),
            )
            .expect("the production resolver builds an HTTP client"),
        });
        let adb_transport = Arc::new(
            Adb::production(Arc::clone(&toolchain), Arc::clone(&sink))
                .with_executor(executor.clone()),
        );
        let frida = Arc::new(Frida::production(Arc::clone(&toolchain), Arc::clone(&sink)));
        let preflight = Arc::new(Preflight::new(
            Arc::clone(&adb_transport),
            Arc::clone(&toolchain),
        ));
        let diagnostics = Arc::new(Diagnostics::with_logs(Arc::clone(&dynamic), logs));
        let operations = Arc::new(Operations::new(
            Arc::clone(&adb_transport),
            Arc::clone(&toolchain),
            Arc::clone(&preflight),
            Arc::clone(&diagnostics),
        ));
        let codeshare = Arc::new(CodeShare::new(
            share.clone(),
            storage.trust_store(),
            platform.dirs().cache.join(CODESHARE_CACHE_DIR),
        ));
        // Constructed, never started: a test that builds state must not bind a
        // port, and `McpServer::new` mints the token a blank setting implies.
        let mcp = Arc::new(McpServer::new(
            McpDeps {
                storage: Arc::clone(&storage),
                toolchain: Arc::clone(&toolchain),
                adb: Arc::clone(&adb_transport),
                frida: Arc::clone(&frida),
                preflight: Arc::clone(&preflight),
                operations: Arc::clone(&operations),
                diagnostics: Arc::clone(&diagnostics),
                codeshare: Arc::clone(&codeshare),
                app_version: env!("CARGO_PKG_VERSION").to_owned(),
                frida_target_version: crate::frida_target_version().to_owned(),
                save_settings: settings_persister(&storage, &toolchain, &diagnostics, &theme_sync),
            },
            McpConfig::from_settings(&storage.settings().get()),
        ));

        let updater_transport = Arc::new(crate::core::updater::FakeUpdateTransport::new());
        let updater = Arc::new(Updater::with_transport(
            Arc::clone(&dynamic),
            Arc::clone(&sink),
            Arc::clone(&updater_transport) as Arc<dyn crate::core::updater::UpdateTransport>,
        ));

        let state = AppState {
            platform: dynamic,
            storage,
            toolchain,
            adb: adb_transport,
            frida,
            preflight,
            operations,
            diagnostics,
            codeshare,
            mcp,
            updater,
            theme_sync,
        };
        state.register_override_secrets(&state.settings());

        Fakes {
            state,
            platform,
            http,
            share: share_http,
            executor,
            emitted,
            updater_transport,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::{ConnectionMode, ConnectionSettings, Theme};
    use crate::core::toolchain::{Tool, ToolSource};

    #[test]
    fn startup_loads_settings_and_starts_no_child_process() {
        let fakes = test_support::fakes();

        assert!(
            fakes.platform.command_calls().is_empty(),
            "startup must not spawn a process: {:?}",
            fakes.platform.command_calls()
        );
        assert!(fakes
            .state
            .settings()
            .mirror_base_url
            .contains("github.com"));
        assert!(fakes.state.logs().is_empty());
    }

    #[test]
    fn saved_overrides_mirror_proxy_and_managed_dir_reach_the_resolver() {
        let fakes = test_support::fakes();
        let adb = fakes.platform.write_executable("custom", "adb");
        let mut settings = fakes.state.settings();
        settings.toolchain.adb_override = Some(adb.to_string_lossy().into_owned());
        settings.mirror_base_url = "https://mirror.test/frida".to_owned();
        settings.proxy_url = "http://127.0.0.1:7890".to_owned();
        settings.managed_dir = "/opt/frida-managed".to_owned();

        fakes.state.save_settings(&settings).expect("settings save");

        let config = fakes.state.toolchain.config();
        assert_eq!(config.override_for(Tool::Adb), Some(adb.as_path()));
        assert_eq!(config.mirror_base_url, "https://mirror.test/frida");
        assert_eq!(config.proxy_url, "http://127.0.0.1:7890");
        assert!(config.managed_enabled);
        assert_eq!(
            config.managed_dir.as_deref(),
            Some(std::path::Path::new("/opt/frida-managed"))
        );
        assert_eq!(
            fakes.state.settings().toolchain.adb_override,
            Some(adb.to_string_lossy().into_owned()),
            "the persisted value is the applied value"
        );
    }

    #[test]
    fn an_override_is_remembered_and_a_cleared_one_returns_to_the_ladder() {
        let fakes = test_support::fakes();
        let adb = fakes.platform.write_executable("custom", "adb");
        let path_text = adb.to_string_lossy().into_owned();

        let snapshot = fakes
            .state
            .set_tool_override(Tool::Adb, Some(adb.clone()))
            .expect("the override is applied");
        assert_eq!(
            snapshot
                .binding(Tool::Adb)
                .map(|binding| binding.version.raw()),
            Some(
                test_support::ADB_VERSION
                    .split_whitespace()
                    .last()
                    .unwrap_or_default()
            )
        );
        assert_eq!(
            fakes.state.settings().toolchain.adb_override,
            Some(adb.to_string_lossy().into_owned())
        );
        assert!(
            fakes
                .state
                .logs()
                .entries(None)
                .iter()
                .all(|entry| !entry.message.contains(path_text.as_str())),
            "a chosen path is registered as a secret, not logged"
        );

        let snapshot = fakes
            .state
            .set_tool_override(Tool::Adb, None)
            .expect("the override is cleared");
        assert_eq!(fakes.state.settings().toolchain.adb_override, None);
        assert_eq!(
            snapshot.binding(Tool::Adb).map(|binding| binding.source),
            Some(ToolSource::Path)
        );
    }

    #[test]
    fn only_adb_and_frida_can_be_overridden() {
        let fakes = test_support::fakes();

        let error = fakes
            .state
            .set_tool_override(Tool::FridaPs, None)
            .expect_err("frida-ps is resolved beside the CLI");

        assert_eq!(error.code, crate::error::ErrorCode::ParamsInvalid);
    }

    #[test]
    fn the_frida_version_comes_from_the_resolved_cli() {
        let fakes = test_support::fakes();

        assert_eq!(
            fakes.state.frida_version().expect("frida resolves"),
            test_support::FRIDA_VERSION
        );
    }

    #[test]
    fn startup_applies_the_settings_a_previous_run_saved() {
        let platform = std::sync::Arc::new(crate::platform::fake::FakePlatform::new());
        let adb = platform.write_executable("custom", "adb");
        let adb_text = adb.to_string_lossy().into_owned();
        let saved = Settings {
            toolchain: crate::core::storage::ToolchainSettings {
                adb_override: Some(adb_text.clone()),
                frida_override: Some("/opt/frida/bin/frida".to_owned()),
            },
            managed_dir: "/opt/frida-managed".to_owned(),
            mirror_base_url: "https://mirror.test/frida".to_owned(),
            proxy_url: "http://127.0.0.1:7890".to_owned(),
            theme: Theme::Light,
            terminal_height: 400,
            auto_preflight_before_inject: true,
            mcp: crate::core::storage::McpSettings::default(),
            connection: crate::core::storage::ConnectionSettings::default(),
            logging: crate::core::storage::LoggingSettings::default(),
        };
        // Write the file the way a previous run would have left it.
        crate::core::storage::SettingsStore::open(platform.clone())
            .expect("the settings store opens")
            .save(&saved)
            .expect("the settings are persisted");

        let emit: Arc<dyn EventSink> = Arc::new(crate::events::RecordingEventSink::new());
        let state = AppState::production(platform.clone(), emit).expect("the shell starts");

        let config = state.toolchain.config();
        assert_eq!(config.override_for(Tool::Adb), Some(adb.as_path()));
        assert_eq!(
            config.override_for(Tool::Frida),
            Some(std::path::Path::new("/opt/frida/bin/frida"))
        );
        assert_eq!(config.mirror_base_url, "https://mirror.test/frida");
        assert_eq!(config.proxy_url, "http://127.0.0.1:7890");
        assert!(config.managed_enabled);
        assert_eq!(
            config.managed_dir.as_deref(),
            Some(std::path::Path::new("/opt/frida-managed"))
        );
        assert_eq!(state.settings().theme, Theme::Light);
        assert!(
            platform.command_calls().is_empty(),
            "loading settings probes nothing: {:?}",
            platform.command_calls()
        );
        assert!(
            state.logs().secrets().contains(&adb_text),
            "a saved tool path is redacted from the first line onwards"
        );
    }

    #[test]
    fn a_remote_token_is_registered_as_a_secret_and_survives_a_redacted_save() {
        let fakes = test_support::fakes();
        let mut settings = fakes.state.settings();
        settings.connection = ConnectionSettings {
            mode: ConnectionMode::Remote,
            remote_host: "127.0.0.1:7891".to_owned(),
            token: "remote-secret".to_owned(),
        };

        let saved = fakes.state.save_settings(&settings).expect("settings save");
        assert_eq!(saved.connection.mode, ConnectionMode::Remote);
        assert!(
            fakes
                .state
                .logs()
                .secrets()
                .iter()
                .any(|secret| secret == "remote-secret"),
            "the remote token is redacted from every line"
        );

        // The UI sends the marker back when it did not round-trip the secret.
        let mut redacted = saved.clone();
        redacted.connection.token = "[redacted]".to_owned();
        let saved = fakes.state.save_settings(&redacted).expect("settings save");
        assert_eq!(saved.connection.token, "remote-secret");
        assert_eq!(fakes.state.settings().connection.token, "remote-secret");

        // An explicit empty value is how the user clears it.
        let mut cleared = saved;
        cleared.connection.token.clear();
        let saved = fakes.state.save_settings(&cleared).expect("settings save");
        assert!(saved.connection.token.is_empty());
    }

    #[test]
    fn a_saved_theme_reaches_the_registered_window_hook() {
        let fakes = test_support::fakes();
        let seen: Arc<std::sync::Mutex<Vec<crate::core::storage::Theme>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorder = Arc::clone(&seen);
        fakes.state.set_theme_sync(Arc::new(move |theme| {
            recorder
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(theme);
        }));

        let mut settings = fakes.state.settings();
        settings.theme = Theme::Light;
        let saved = fakes.state.save_settings(&settings).expect("settings save");

        assert_eq!(saved.theme, Theme::Light);
        assert_eq!(
            seen.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            [Theme::Light],
            "the native title bar follows the theme that was just persisted"
        );

        // A save that fails before the write fires nothing: the window must not
        // end up on a theme the next launch would not restore.
        let mut broken = saved;
        broken.theme = Theme::System;
        broken.proxy_url = "http://".to_owned();
        let fakes = test_support::fakes_with_owned_transport();
        fakes.state.set_theme_sync({
            let recorder = Arc::clone(&seen);
            Arc::new(move |theme| {
                recorder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(theme);
            })
        });
        fakes
            .state
            .save_settings(&broken)
            .expect_err("the proxy cannot build a client");

        assert_eq!(
            seen.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_slice(),
            [Theme::Light],
            "a rejected save must not re-theme the window"
        );
    }

    #[test]
    fn a_state_without_a_registered_hook_saves_normally() {
        let fakes = test_support::fakes();
        let mut settings = fakes.state.settings();
        settings.theme = Theme::System;

        let saved = fakes.state.save_settings(&settings).expect("settings save");

        assert_eq!(saved.theme, Theme::System);
        assert_eq!(fakes.state.settings().theme, Theme::System);
    }

    #[test]
    fn a_saved_proxy_reaches_the_update_transport() {
        let fakes = test_support::fakes();
        let mut settings = fakes.state.settings();
        settings.proxy_url = "http://127.0.0.1:7890".to_owned();

        fakes.state.save_settings(&settings).expect("settings save");

        assert_eq!(fakes.updater_transport.proxy(), "http://127.0.0.1:7890");
    }

    #[test]
    fn a_proxy_that_cannot_build_a_client_is_never_persisted() {
        let fakes = test_support::fakes_with_owned_transport();
        let before = fakes.state.settings();
        let mut broken = before.clone();
        broken.proxy_url = "http://".to_owned();

        let error = fakes
            .state
            .save_settings(&broken)
            .expect_err("a proxy with no host cannot build a client");

        assert_eq!(error.code, crate::error::ErrorCode::DownloadFailed);
        assert_eq!(
            fakes.state.settings(),
            before,
            "nothing was written, so the next launch is not bricked"
        );
        assert_eq!(
            fakes.state.toolchain.config().proxy_url,
            before.proxy_url,
            "and the resolver is still on the proxy that works"
        );
        let on_disk = crate::core::storage::SettingsStore::open(fakes.platform.clone())
            .expect("the store reopens")
            .get();
        assert_eq!(on_disk, before, "a reopened store sees the old value");
    }

    #[test]
    fn a_failed_write_rolls_the_resolver_back_to_what_is_still_in_force() {
        let fakes = test_support::fakes_with_owned_transport();
        let mut good = fakes.state.settings();
        good.mirror_base_url = "https://mirror.test/first".to_owned();
        fakes
            .state
            .save_settings(&good)
            .expect("the first save lands");

        // Make the next atomic write fail at the seam the store uses: a document
        // that cannot be restricted to its owner is refused rather than written.
        fakes.platform.refuse_private_permissions();

        let mut next = fakes.state.settings();
        next.mirror_base_url = "https://mirror.test/second".to_owned();
        let error = fakes
            .state
            .save_settings(&next)
            .expect_err("the write cannot succeed");

        assert_eq!(error.code, crate::error::ErrorCode::StorageIo);
        assert_eq!(
            fakes.state.toolchain.config().mirror_base_url,
            "https://mirror.test/first",
            "the resolver keeps the mirror that is still on disk"
        );
        let on_disk = crate::core::storage::SettingsStore::open(fakes.platform.clone())
            .expect("the store reopens")
            .get();
        assert_eq!(on_disk.mirror_base_url, "https://mirror.test/first");
    }
}
