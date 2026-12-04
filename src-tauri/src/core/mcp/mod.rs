//! The built-in MCP server: a loopback JSON-RPC endpoint over the workbench
//! (ARCHITECTURE §4.13).
//!
//! An external agent — any MCP client, editor, or CLI — connects to
//! `http://127.0.0.1:<port>/mcp` and drives the same modules the UI drives:
//! devices, `frida-server`, pre-flight, scripts, sessions, profiles. The server
//! owns a listener and nothing else; every call is a call onto a module
//! [`McpDeps`] already holds, so the MCP surface cannot drift from the IPC
//! surface behind the user's back.
//!
//! Three invariants hold here and nowhere else:
//!
//! - **Loopback only.** The listener binds `127.0.0.1`; [`McpServer::start`] has
//!   no host parameter, so no configuration can expose it to a network.
//! - **No Tauri, no state.** Persisting a setting goes through the injected
//!   `save_settings` callback, so this module stays beneath `state.rs` in the
//!   dependency graph and stays testable without a window.
//! - **The token is never logged.** It is returned by [`McpServer::status`] for
//!   the settings panel to display and is registered as a diagnostic secret by
//!   the caller; a log line that carries it is scrubbed like any other secret.
//!
//! ```
//! # use std::sync::Arc;
//! # use frida_gui_helper_lib::core::mcp::{McpConfig, McpServer};
//! # fn build(deps: frida_gui_helper_lib::core::mcp::McpDeps) {
//! let server = McpServer::new(deps, McpConfig { port: 27045, require_auth: true, auth_token: String::new() });
//! assert!(!server.status().running, "construction binds nothing");
//! assert_eq!(server.status().endpoint_url, "http://127.0.0.1:27045/mcp");
//! # }
//! ```

mod http;
mod protocol;
mod resources;
mod tools;

#[cfg(test)]
mod tests;

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::core::adb::Adb;
use crate::core::codeshare::CodeShare;
use crate::core::diagnostics::Diagnostics;
use crate::core::frida::Frida;
use crate::core::operations::Operations;
use crate::core::preflight::Preflight;
use crate::core::storage::{Settings, Storage};
use crate::core::toolchain::Toolchain;
use crate::error::{AppError, ErrorCode};
use crate::events::LogLevel;

/// The only interface address the listener ever binds.
pub const HOST: &str = "127.0.0.1";

/// The path the streamable-HTTP endpoint answers on.
pub const ENDPOINT_PATH: &str = "/mcp";

/// Longest the teardown waits for the accept loop before it is aborted.
const STOP_DEADLINE: Duration = Duration::from_secs(2);

/// Log source every line from this module carries.
const SOURCE: &str = "mcp";

/// Distinguishes the tokens minted inside one process.
static TOKEN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Persists settings through the caller's own write path.
///
/// A boxed callback rather than a direct call so this module never reaches for
/// `AppState`: the workbench keeps one settings-save implementation (normalise,
/// apply to the resolver, then write) and the MCP surface reuses it.
pub type SaveSettings = Arc<dyn Fn(&Settings) -> Result<Settings, AppError> + Send + Sync>;

/// The core modules the MCP surface calls into, plus the metadata it reports.
///
/// Every field is a handle the workbench already owns; nothing is constructed
/// here. That is what keeps an MCP tool a one-line delegation instead of a
/// second implementation of the same work.
pub struct McpDeps {
    /// Profiles, settings, the script library, and the trust store.
    pub storage: Arc<Storage>,
    /// Tool resolution and the single-ABI server cache.
    pub toolchain: Arc<Toolchain>,
    /// Device transport.
    pub adb: Arc<Adb>,
    /// The concurrent session engine.
    pub frida: Arc<Frida>,
    /// The seven pre-flight checks and their repairs.
    pub preflight: Arc<Preflight>,
    /// The eighteen allowlisted palette operations.
    pub operations: Arc<Operations>,
    /// The redacting log ring.
    pub diagnostics: Arc<Diagnostics>,
    /// The CodeShare client, kept for parity with the IPC surface.
    pub codeshare: Arc<CodeShare>,
    /// Product version reported by `initialize`.
    pub app_version: String,
    /// Pinned Frida component version reported by `get_workbench_status`.
    pub frida_target_version: String,
    /// The one write path for `update_settings`.
    pub save_settings: SaveSettings,
}

impl std::fmt::Debug for McpDeps {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpDeps")
            .field("app_version", &self.app_version)
            .field("frida_target_version", &self.frida_target_version)
            .finish_non_exhaustive()
    }
}

/// What the listener is told to do.
///
/// `port: 0` asks the OS for an ephemeral port, which is how the tests never
/// collide with a real workbench; a settings-derived port is always validated
/// by [`crate::core::storage::McpSettings`] before it gets here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpConfig {
    /// Loopback port; `0` means "let the OS choose".
    pub port: u16,
    /// Whether a bearer token is required.
    pub require_auth: bool,
    /// Token clients present; blank asks [`McpServer`] to mint one.
    pub auth_token: String,
}

impl McpConfig {
    /// The configuration a stored [`Settings`] describes.
    #[must_use]
    pub fn from_settings(settings: &Settings) -> Self {
        Self {
            port: settings.mcp.port,
            require_auth: settings.mcp.require_auth,
            auth_token: settings.mcp.auth_token.trim().to_owned(),
        }
    }
}

/// The server as the settings panel, the status tool, and the tests see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpStatus {
    /// Whether a listener is accepting requests right now.
    pub running: bool,
    /// Interface the listener binds; always [`HOST`].
    pub host: String,
    /// Port in force (the bound one once listening).
    pub port: u16,
    /// The URL an MCP client is configured with.
    pub endpoint_url: String,
    /// Whether requests must carry the bearer token.
    pub require_auth: bool,
    /// The token in force; empty when `require_auth` is off.
    pub auth_token: String,
    /// Tool calls served since the process started.
    pub total_calls: u64,
    /// Most recent tool that ran.
    pub last_tool: Option<String>,
    /// RFC 3339 timestamp of that call.
    pub last_call_at: Option<String>,
    /// Most recent tool failure, already redacted.
    pub last_error: Option<String>,
    /// How many tools the surface offers.
    pub tool_count: usize,
}

/// The auth policy in force, read per request so a change needs no restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthConfig {
    /// Whether the bearer token is required.
    pub(crate) require_auth: bool,
    /// The token a client must present.
    pub(crate) token: String,
}

/// Call counters behind [`McpStatus`].
#[derive(Debug, Clone, Default)]
struct Metrics {
    total_calls: u64,
    last_tool: Option<String>,
    last_call_at: Option<String>,
    last_error: Option<String>,
}

/// What the listener and every in-flight request share.
///
/// One lock per concern: the auth policy is read once per request, the counters
/// once per tool call, and neither is held across an `await`.
pub(crate) struct Shared {
    deps: McpDeps,
    auth: Mutex<AuthConfig>,
    running: AtomicBool,
    port: AtomicU16,
    metrics: Mutex<Metrics>,
}

impl Shared {
    /// The module handles a tool delegates to.
    pub(crate) fn deps(&self) -> &McpDeps {
        &self.deps
    }

    /// The auth policy in force.
    pub(crate) fn auth(&self) -> AuthConfig {
        lock(&self.auth).clone()
    }

    /// Replaces the auth policy without touching the listener.
    pub(crate) fn set_auth(&self, require_auth: bool, token: String) {
        let mut auth = lock(&self.auth);
        auth.require_auth = require_auth;
        if !token.is_empty() {
            auth.token = token;
        }
    }

    /// Whether the accept loop is live.
    pub(crate) fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
    }

    /// The port in force.
    pub(crate) fn port(&self) -> u16 {
        self.port.load(Ordering::SeqCst)
    }

    fn set_port(&self, port: u16) {
        self.port.store(port, Ordering::SeqCst);
    }

    /// The URL a client is configured with.
    pub(crate) fn endpoint_url(&self) -> String {
        format!("http://{HOST}:{}{ENDPOINT_PATH}", self.port())
    }

    /// The server as the settings panel and the status tool see it.
    ///
    /// Built from this one place so the `mcp_status` IPC command (Stage 2), the
    /// `get_workbench_status` tool, and the tests cannot disagree about what is
    /// running.
    pub(crate) fn status(&self) -> McpStatus {
        let auth = self.auth();
        let metrics = lock(&self.metrics).clone();

        McpStatus {
            running: self.is_running(),
            host: HOST.to_owned(),
            port: self.port(),
            endpoint_url: self.endpoint_url(),
            require_auth: auth.require_auth,
            auth_token: auth.token,
            total_calls: metrics.total_calls,
            last_tool: metrics.last_tool,
            last_call_at: metrics.last_call_at,
            last_error: metrics.last_error,
            tool_count: tools::count(),
        }
    }

    /// Records one tool call: it happened, what it was, and what went wrong.
    pub(crate) fn record_call(&self, tool: &str, at: String, error: Option<&str>) {
        let mut metrics = lock(&self.metrics);
        metrics.total_calls = metrics.total_calls.saturating_add(1);
        metrics.last_tool = Some(tool.to_owned());
        metrics.last_call_at = Some(at);
        metrics.last_error = error.map(str::to_owned);
    }
}

/// One live listener, and the task that owns it.
///
/// Cancelling that task closes the socket: the listener is the task's own local,
/// so the port is released when the task is dropped — which `stop` confirms by
/// awaiting the handle.
struct Live {
    handle: JoinHandle<()>,
}

/// The built-in MCP server.
///
/// Construction binds nothing: the workbench builds it with the rest of
/// `AppState` and starts it only once the shell is actually opening, so a unit
/// test that builds state never occupies a port.
pub struct McpServer {
    shared: Arc<Shared>,
    live: Mutex<Option<Live>>,
}

impl McpServer {
    /// Builds the server around handles that are already wired.
    ///
    /// A blank token is minted here rather than in [`Default`](std::default::Default)
    /// for settings, so [`Settings::default`] stays deterministic while a live
    /// server can never run with authentication enabled and no token.
    #[must_use]
    pub fn new(deps: McpDeps, initial: McpConfig) -> Self {
        let token = usable_token(initial.auth_token);
        let shared = Arc::new(Shared {
            deps,
            auth: Mutex::new(AuthConfig {
                require_auth: initial.require_auth,
                token,
            }),
            running: AtomicBool::new(false),
            port: AtomicU16::new(initial.port),
            metrics: Mutex::new(Metrics::default()),
        });

        Self {
            shared,
            live: Mutex::new(None),
        }
    }

    /// Binds the loopback listener and serves until [`McpServer::stop`].
    ///
    /// A previous listener is stopped first, so a port change is a restart
    /// rather than a bind failure.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Internal`] when the port cannot be bound — another process
    /// owns it, or the OS refuses the address.
    pub async fn start(&self, config: McpConfig) -> Result<McpStatus, AppError> {
        self.stop().await;

        let token = usable_token(config.auth_token);
        let listener = TcpListener::bind((HOST, config.port))
            .await
            .map_err(|error| bind_failure(config.port, &error))?;
        let port = listener
            .local_addr()
            .map_err(|error| bind_failure(config.port, &error))?
            .port();

        // Publish the policy before the first request can arrive.
        self.shared.set_auth(config.require_auth, token);
        self.shared.set_port(port);
        self.shared.set_running(true);

        let shared = Arc::clone(&self.shared);
        let handle = tokio::spawn(http::accept_loop(listener, shared));

        *lock(&self.live) = Some(Live { handle });

        self.shared.deps.diagnostics.logs().push(
            LogLevel::Info,
            SOURCE,
            &format!("mcp server listening on {}", self.shared.endpoint_url()),
        );

        Ok(self.status())
    }

    /// Stops the listener and waits a bounded time for its teardown.
    ///
    /// Cancelling the accept task drops the listener with it, so awaiting the
    /// handle is what proves the port was released. The deadline guards the
    /// promise, not the normal case, and a request already in flight is a
    /// separate task that finishes on its own.
    ///
    /// Idempotent: stopping a server that is not running reports its state and
    /// does nothing else.
    pub async fn stop(&self) -> McpStatus {
        let Some(live) = self.take_live() else {
            return self.status();
        };

        let mut handle = live.handle;
        handle.abort();
        let _ = tokio::time::timeout(STOP_DEADLINE, &mut handle).await;

        self.shared.set_running(false);
        self.shared
            .deps
            .diagnostics
            .logs()
            .push(LogLevel::Info, SOURCE, "mcp server stopped");

        self.status()
    }

    /// Stops the listener from a synchronous context, such as the shutdown hook.
    ///
    /// Does not wait: a closing window has a bounded teardown budget, and an
    /// aborted accept task has already given up the socket.
    pub fn stop_blocking(&self) {
        let Some(live) = self.take_live() else {
            return;
        };

        live.handle.abort();
        self.shared.set_running(false);
        self.shared
            .deps
            .diagnostics
            .logs()
            .push(LogLevel::Info, SOURCE, "mcp server stopped");
    }

    /// Replaces the auth policy of a running listener.
    ///
    /// A blank token mints a new one: authentication cannot be left enabled with
    /// nothing to present.
    pub fn update_auth(&self, require_auth: bool, auth_token: String) {
        self.shared.set_auth(require_auth, usable_token(auth_token));
    }

    /// The server as the settings panel and the status tool see it.
    #[must_use]
    pub fn status(&self) -> McpStatus {
        self.shared.status()
    }

    /// Mints a 32-character lowercase hex token.
    ///
    /// No CSPRNG crate is linked for this: `RandomState` is seeded by the OS, and
    /// hashing several fresh instances together with the clock, the process id,
    /// and two stack addresses makes a guess depend on state no other process can
    /// observe. A token that has to be pasted into an agent's config needs to be
    /// unguessable on this host, not publishable.
    #[must_use]
    pub fn generate_token() -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default();
        let sequence = TOKEN_SEQ.fetch_add(1, Ordering::Relaxed);
        let local = 0u64;

        let mut hasher = Sha256::new();
        hasher.update(nanos.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        hasher.update(sequence.to_le_bytes());
        hasher.update((&local as *const u64 as usize as u64).to_le_bytes());
        hasher.update((&hasher as *const Sha256 as usize as u64).to_le_bytes());

        // Each `RandomState` is seeded from the OS CSPRNG, so mixing several of
        // them with the values above adds entropy this process cannot derive.
        for round in 0..4u64 {
            let mut seeded = RandomState::new().build_hasher();
            nanos.hash(&mut seeded);
            sequence.hash(&mut seeded);
            round.hash(&mut seeded);
            hasher.update(seeded.finish().to_le_bytes());
        }

        hasher
            .finalize()
            .iter()
            .take(16)
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn take_live(&self) -> Option<Live> {
        lock(&self.live).take()
    }
}

/// A token that can actually be presented, minting one when blank.
fn usable_token(token: String) -> String {
    let token = token.trim().to_owned();
    if token.is_empty() {
        McpServer::generate_token()
    } else {
        token
    }
}

fn bind_failure(port: u16, error: &std::io::Error) -> AppError {
    AppError::new(
        ErrorCode::Internal,
        format!("The built-in MCP server could not bind {HOST}:{port}"),
    )
    .with_detail(error.to_string())
}

/// A poisoned lock is recovered rather than propagated: a counter is not state a
/// failed request may invalidate.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
