//! `frida` — the concurrent multi-session engine (docs/ARCHITECTURE.md §4.4).
//!
//! One module owns everything between "the user pressed Inject" and "the script
//! ran, ended, and left nothing behind". [`Frida::start`], [`Frida::stop`],
//! [`Frida::restart`], [`Frida::list`], and [`Frida::logs`] are the lifecycle;
//! [`Frida::wait_ready`], [`Frida::call_rpc`], and [`Frida::eval_in_session`] are
//! what a live session can answer; [`Frida::clear_history`] and
//! [`Frida::stop_all_and_wait`] cover history and shutdown.
//!
//! The invariants are absolute, because every v1.0.9 session bug lived in one of
//! them:
//!
//! - **Bounded.** A physical output line is always drained, never buffered whole
//!   (a two-megabyte line must not deadlock the child or exhaust memory), and
//!   each session keeps at most [`Limits::max_log_entries`] lines inside
//!   [`Limits::max_log_bytes`] bytes.
//! - **Isolated.** Output is attributed by [`SessionId`] only. Two sessions
//!   running at once never share a line, a sequence number, or a temp file.
//! - **Ordered.** The retained ring and the emitted `session:log` events carry
//!   the same monotonic sequence, assigned under one lock, so a log tab that
//!   follows events and a `session_logs` catch-up can never disagree.
//! - **Terminating.** `stop` is idempotent, terminates the child's whole tree,
//!   waits for the stream drain, records `exitReason`/`exitCode`/`durationMs`,
//!   removes the temp files, and only then reports the final `session:updated`.
//! - **Honest.** "Spawned" is not "attached". A session publishes its attach
//!   outcome on a readiness channel, so a failed attach is an error the caller
//!   can act on instead of a tab that looks alive and prints nothing.
//! - **Private.** A hook script is published with owner-only permissions and is
//!   deleted on every exit path, including a shutdown deadline; a crashed run's
//!   leftovers expire after seven days.
//!
//! Nothing here imports Tauri: every state change leaves through the
//! [`EventSink`] seam as `session:updated`, `session:log`, or `app:log`, and the
//! process, path, and permission differences live behind [`Platform`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Map, Value};
use tokio::io::BufReader;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::core::script_params;
use crate::core::script_params::ParamValues;
use crate::core::toolchain::{Tool, Toolchain};
use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};
use crate::events::{
    AppLog, EventPayload, EventSink, LogLevel, LogStream, SessionLog, SessionState, SessionUpdated,
};
use crate::platform::Platform;

mod args;
mod bridge;
mod logfile;
mod model;
mod session;
mod stream;
mod temp;
#[cfg(test)]
mod tests;

use bridge::PythonProbe;
pub use bridge::{is_cli_banner_line, BridgeEvent};
pub use logfile::{default_log_dir, resolve_cli_output_args, session_log_filename};
use model::{duration_ms, timestamp_now};
pub use model::{
    ExitReason, InjectMode, LogExportOutcome, SessionId, SessionInfo, SessionLogEntry,
    StartRequest, TargetKind, DEFAULT_MAX_LOG_FILE_BYTES,
};
use session::{lock, ReadyState, Runner, Session};
use stream::LineDetail;
use temp::TempScript;

/// Log source every session lifecycle line carries.
const SOURCE: &str = "frida";

/// Log source prefix for a session line mirrored into `app:log`.
const MIRROR_SOURCE_PREFIX: &str = "frida:";

/// How many stderr/error lines of one session are mirrored into `app:log`.
///
/// A script that throws in a loop must not be able to evict the application log,
/// but the first fifty lines are what explains a failed injection — and the
/// terminal drawer's event stream is not where a support bundle looks.
const MIRROR_BUDGET: usize = 50;

/// How long a quiet CLI session is given to print a banner or a prompt before it
/// is accepted as attached.
///
/// The CLI has no readiness event: a script that prints nothing produces no
/// output at all, and refusing it would report a working injection as a failure.
const CLI_SETTLE: Duration = Duration::from_millis(1_200);

/// How often [`Frida::wait_ready`] re-reads the readiness channel.
const READY_POLL: Duration = Duration::from_millis(10);

/// Budgets and deadlines the engine runs under.
///
/// Every field has a production default; tests shrink them to make a budget
/// observable without writing megabytes or waiting seconds.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Bytes retained per physical line before the truncation marker.
    pub max_line_bytes: usize,
    /// Lines retained per session.
    pub max_log_entries: usize,
    /// Bytes retained per session.
    pub max_log_bytes: usize,
    /// Completed sessions kept in history.
    pub max_history: usize,
    /// How often the supervisor asks whether the child exited.
    pub poll_interval: Duration,
    /// How long the supervisor waits for the pipes to drain after exit.
    pub stream_grace: Duration,
    /// How long `stop` waits for the teardown to finish.
    pub stop_deadline: Duration,
    /// Age at which an orphaned hook script is pruned at startup.
    pub stale_script_age: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_line_bytes: stream::MAX_LINE_BYTES,
            max_log_entries: 2_000,
            max_log_bytes: 4 * 1024 * 1024,
            max_history: 50,
            poll_interval: Duration::from_millis(20),
            stream_grace: Duration::from_secs(2),
            stop_deadline: Duration::from_secs(10),
            stale_script_age: temp::STALE_AFTER,
        }
    }
}

/// Where the Frida CLI comes from.
///
/// The engine spawns exactly one executable and nothing else, so this is the
/// whole toolchain surface it needs. The product resolves through
/// [`Toolchain`]; a test injects [`FixedCli`] and never touches a real Frida.
pub trait CliResolver: Send + Sync {
    /// The executable to spawn.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ToolchainMissing`] or [`ErrorCode::ToolchainProbeFailed`]
    /// when no usable CLI is available.
    fn resolve(&self) -> Result<PathBuf, AppError>;
}

/// Resolves the CLI through the toolchain ladder (§5.1).
#[derive(Debug)]
pub struct ToolchainCli {
    toolchain: Arc<Toolchain>,
}

impl ToolchainCli {
    /// Wraps a resolved-on-demand toolchain.
    #[must_use]
    pub fn new(toolchain: Arc<Toolchain>) -> Self {
        Self { toolchain }
    }
}

impl CliResolver for ToolchainCli {
    fn resolve(&self) -> Result<PathBuf, AppError> {
        self.toolchain
            .resolve(Tool::Frida)
            .map(|binding| binding.path)
    }
}

/// A CLI path supplied by the caller: a headless run, or a test stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedCli {
    path: PathBuf,
}

impl FixedCli {
    /// Pins the executable the engine spawns.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl CliResolver for FixedCli {
    fn resolve(&self) -> Result<PathBuf, AppError> {
        Ok(self.path.clone())
    }
}

/// Everything a restart may replace in the session's original request.
///
/// An empty value is exactly [`Frida::restart`]: the original request is re-run
/// verbatim. Every populated field is a deliberate change the caller asked for,
/// which is why they travel together instead of as seven positional arguments.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RestartOverrides {
    /// Replacement script source; the `@frida-gui` block is re-read from it.
    pub script_source: Option<String>,
    /// Replacement script name for the tab.
    pub script_name: Option<String>,
    /// Replacement workbook script identity.
    pub script_id: Option<String>,
    /// Replacement parameter values.
    pub values: Option<ParamValues>,
    /// Merge [`RestartOverrides::values`] onto the original values instead of
    /// replacing them. A restart from a partially filled form keeps the rest.
    pub merge_values: bool,
    /// Replacement extra CLI flags.
    pub extra_args: Option<Vec<String>>,
    /// Replacement environment variables.
    pub env: Option<BTreeMap<String, String>>,
    /// Replacement remote `frida-server` endpoint; `None` keeps the original.
    pub remote_host: Option<String>,
    /// Replacement remote token; `None` keeps the original.
    ///
    /// A restart re-runs the original request, so a token the user just saved
    /// can be applied without rebuilding the request by hand.
    pub token: Option<String>,
    /// Replacement gadget flag; `None` keeps the original transport.
    ///
    /// A restart against a gadget is the same re-injection with a different
    /// endpoint kind, which the engine normalises exactly as a fresh start.
    pub is_gadget: Option<bool>,
}

impl RestartOverrides {
    /// Applies every populated field onto `request`.
    fn apply(self, request: &mut StartRequest) {
        if let Some(source) = self.script_source {
            request.script_source = source;
        }
        if let Some(name) = self.script_name {
            request.script_name = name;
        }
        if let Some(script_id) = self.script_id {
            request.script_id = Some(script_id);
        }
        if let Some(values) = self.values {
            request.values = if self.merge_values {
                let mut merged = std::mem::take(&mut request.values);
                merged.extend(values);
                merged
            } else {
                values
            };
        }
        if let Some(extra_args) = self.extra_args {
            request.extra_args = extra_args;
        }
        if let Some(env) = self.env {
            request.env = env;
        }
        if let Some(is_gadget) = self.is_gadget {
            request.is_gadget = is_gadget;
        }
        if let Some(remote_host) = self.remote_host {
            request.remote_host = Some(remote_host);
        }
        if let Some(token) = self.token {
            request.token = Some(token);
        }
    }
}

/// The concurrent multi-session engine.
///
/// Cheap to clone: every clone shares one registry, so the Tauri state, a
/// command, and a shutdown hook can each hold one handle.
#[derive(Clone)]
pub struct Frida {
    inner: Arc<Inner>,
}

impl Frida {
    /// Builds an engine with the production budgets.
    #[must_use]
    pub fn new(
        platform: Arc<dyn Platform>,
        cli: Arc<dyn CliResolver>,
        sink: Arc<dyn EventSink>,
    ) -> Self {
        Self::with_limits(platform, cli, sink, Limits::default())
    }

    /// Builds an engine with explicit budgets, and prunes stale hook scripts.
    ///
    /// Pruning happens here — once, at startup — because the alternative is a
    /// crashed run's script living in the temp directory forever.
    #[must_use]
    pub fn with_limits(
        platform: Arc<dyn Platform>,
        cli: Arc<dyn CliResolver>,
        sink: Arc<dyn EventSink>,
        limits: Limits,
    ) -> Self {
        let removed = temp::prune_stale_scripts(
            platform.as_ref(),
            SystemTime::now(),
            limits.stale_script_age,
        );

        let inner = Inner {
            platform,
            cli,
            sink,
            limits,
            registry: Mutex::new(BTreeMap::new()),
            order: AtomicU64::new(0),
            python: PythonProbe::new(),
        };

        if removed > 0 {
            inner.note(
                LogLevel::Info,
                format!("Removed {removed} temporary hook script(s) left behind by an earlier run"),
            );
        }

        Self {
            inner: Arc::new(inner),
        }
    }

    /// Builds an engine that resolves the CLI through `toolchain`.
    #[must_use]
    pub fn production(toolchain: Arc<Toolchain>, sink: Arc<dyn EventSink>) -> Self {
        let platform = Arc::clone(toolchain.platform());

        Self::new(
            platform,
            Arc::new(ToolchainCli::new(Arc::clone(&toolchain))),
            sink,
        )
    }

    /// Starts one session and publishes it as running.
    ///
    /// The returned snapshot says `running`; whether the script *attached* is
    /// what [`Frida::wait_ready`] answers. The two are different questions and a
    /// caller that conflates them shows the user a lie during a slow attach.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DeviceNotFound`] for an empty serial,
    /// [`ErrorCode::TargetNotFound`] for an empty or impossible target,
    /// [`ErrorCode::ScriptInvalid`]/[`ErrorCode::ParamsInvalid`] when the script
    /// or its parameters are unusable, and a toolchain or IO error when the CLI
    /// cannot be resolved, written to, or spawned.
    pub async fn start(&self, request: StartRequest) -> Result<SessionInfo, AppError> {
        self.inner.start(request).await
    }

    /// Stops one session and waits for its complete teardown.
    ///
    /// Idempotent: a session that is already stopping or already finished is
    /// reported as it stands, never as an error.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::SessionNotFound`] when the id is unknown.
    pub async fn stop(&self, id: &SessionId) -> Result<SessionInfo, AppError> {
        self.inner.stop(id).await
    }

    /// Waits until a session's script is attached, or explains why it is not.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::SessionNotFound`] for an unknown id,
    /// [`ErrorCode::TargetNotFound`] when the runner reported an attach, spawn,
    /// or load failure, and [`ErrorCode::SessionExited`] when the process ended
    /// before it attached.
    pub async fn wait_ready(
        &self,
        id: &SessionId,
        timeout: Duration,
    ) -> Result<SessionInfo, AppError> {
        self.inner.wait_ready(id, timeout).await
    }

    /// Calls one export the script declares through `rpc.exports`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::SessionNotFound`] for an unknown id, an error explaining that
    /// the session is running on the CLI runner when it has no RPC surface, the
    /// script's own failure, [`ErrorCode::SessionExited`] when the session ended
    /// mid-call, and [`ErrorCode::SpawnTimeout`] when the answer never arrived.
    pub async fn call_rpc(
        &self,
        id: &SessionId,
        method: &str,
        args: Vec<Value>,
        timeout: Duration,
    ) -> Result<Value, AppError> {
        self.inner.call_rpc(id, method, args, timeout).await
    }

    /// Evaluates JavaScript in the live script's own realm.
    ///
    /// # Errors
    ///
    /// As [`Frida::call_rpc`].
    pub async fn eval_in_session(
        &self,
        id: &SessionId,
        code: &str,
        timeout: Duration,
    ) -> Result<Value, AppError> {
        self.inner.eval(id, code, timeout).await
    }

    /// Lists the exports the live script declares, internal helpers excluded.
    ///
    /// # Errors
    ///
    /// As [`Frida::call_rpc`].
    pub async fn list_rpc_exports(
        &self,
        id: &SessionId,
        timeout: Duration,
    ) -> Result<Vec<String>, AppError> {
        self.inner.list_rpc_exports(id, timeout).await
    }

    /// Stops `id` — if it is still running — and starts a fresh session from the
    /// original immutable request.
    ///
    /// The previous process is confirmed gone first. If that cannot be confirmed
    /// inside [`Limits::stop_deadline`], no second CLI is spawned: two Frida
    /// processes attached to one target is worse than a restart the user retries.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::SessionNotFound`] for an unknown id,
    /// [`ErrorCode::SpawnTimeout`] when the previous session did not confirm its
    /// teardown in time, and the [`Frida::start`] errors.
    pub async fn restart(&self, id: &SessionId) -> Result<SessionInfo, AppError> {
        self.inner.restart(id, RestartOverrides::default()).await
    }

    /// Restarts a session with a changed script, values, flags, or environment.
    ///
    /// # Errors
    ///
    /// As [`Frida::restart`].
    pub async fn restart_with_overrides(
        &self,
        id: &SessionId,
        overrides: RestartOverrides,
    ) -> Result<SessionInfo, AppError> {
        self.inner.restart(id, overrides).await
    }

    /// Every known session, newest first.
    #[must_use]
    pub fn list(&self) -> Vec<SessionInfo> {
        self.inner.list()
    }

    /// One session, when the id is known.
    #[must_use]
    pub fn get(&self, id: &SessionId) -> Option<SessionInfo> {
        self.inner.get(id)
    }

    /// Every live session attached to `target` on `serial`.
    ///
    /// The pid is consulted only when the caller has one: it is the strongest
    /// identity, because two process names can share a target and a package can
    /// be renamed between runs while the pid keeps pointing at the same process.
    #[must_use]
    pub fn active_for_target(
        &self,
        serial: &str,
        target: &str,
        pid: Option<u32>,
    ) -> Vec<SessionInfo> {
        self.inner.active_for_target(serial, target, pid)
    }

    /// Records crash evidence a caller collected for one session.
    ///
    /// Best-effort by design: evidence about a session that already ended is
    /// still worth keeping, and an unknown id is a no-op rather than an error
    /// that would lose the evidence.
    pub fn attach_crash_evidence(&self, id: &SessionId, evidence: Value) {
        self.inner.attach_crash_evidence(id, evidence);
    }

    /// Retained output for one session, optionally only newer than `after_seq`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::SessionNotFound`] when the id is unknown.
    pub fn logs(
        &self,
        id: &SessionId,
        after_seq: Option<u64>,
    ) -> Result<Vec<SessionLogEntry>, AppError> {
        let session = self.inner.session(id)?;
        let entries = lock(&session.logs).entries_after(after_seq);

        Ok(entries)
    }

    /// Copies one session's complete output to `destination`.
    ///
    /// A session that was writing a log file is copied from that file, so the
    /// export carries every line the run produced rather than the retained
    /// window. A session with no file exports the lines the ring still holds.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::SessionNotFound`] for an unknown id,
    /// [`ErrorCode::ParamsInvalid`] for a blank destination or one with no
    /// directory, and [`ErrorCode::StorageIo`] when the file cannot be written.
    pub fn export_logs(
        &self,
        id: &SessionId,
        destination: &Path,
    ) -> Result<LogExportOutcome, AppError> {
        self.inner.export_logs(id, destination)
    }

    /// Exports one session, naming the file inside `log_dir` when the caller did
    /// not name one.
    ///
    /// The generated name is [`session_log_filename`]'s job, because it needs the
    /// target and the id — both of which the engine holds, not the caller.
    ///
    /// # Errors
    ///
    /// As [`Frida::export_logs`], plus [`ErrorCode::SessionNotFound`] when the id
    /// is unknown and no destination was given.
    pub fn export_logs_or_default(
        &self,
        id: &SessionId,
        destination: Option<&Path>,
        log_dir: &Path,
    ) -> Result<LogExportOutcome, AppError> {
        let destination = match destination {
            Some(destination) => destination.to_path_buf(),
            None => {
                let info = self
                    .inner
                    .get(id)
                    .ok_or_else(|| AppError::session_not_found(id.as_str()))?;

                log_dir.join(session_log_filename(&info.target, id))
            }
        };

        self.export_logs(id, &destination)
    }

    /// Drops completed sessions and returns how many were removed.
    ///
    /// A running or stopping session is never removed: its process still exists,
    /// and its history is what the user is watching.
    pub fn clear_history(&self) -> usize {
        self.inner.clear_history()
    }

    /// Stops every live session and waits up to `timeout` for their teardown.
    ///
    /// Returns how many sessions it stopped. When the deadline passes, the
    /// remaining hook scripts are deleted anyway: a shutdown that is late must
    /// not leave a user's script on disk. Only sessions that are still
    /// unconfirmed are reported as `cancelled`; one that already exited keeps the
    /// verdict its supervisor published.
    pub async fn stop_all_and_wait(&self, timeout: Duration) -> usize {
        self.inner.stop_all_and_wait(timeout).await
    }
}

/// How one session's child is launched.
enum Launch {
    /// The plain `frida` CLI, with the temp hook script.
    Cli,
    /// The embedded Python runner, with a config file.
    Bridge {
        /// The interpreter that owns the CLI.
        python: PathBuf,
        /// `--runtime` value the caller asked for, already validated.
        runtime: Option<String>,
    },
}

impl Launch {
    fn runner(&self) -> Runner {
        match self {
            Self::Cli => Runner::Cli,
            Self::Bridge { .. } => Runner::Bridge,
        }
    }
}

/// The shared half of [`Frida`], so a spawned task can own a handle.
struct Inner {
    platform: Arc<dyn Platform>,
    cli: Arc<dyn CliResolver>,
    sink: Arc<dyn EventSink>,
    limits: Limits,
    /// Every session by id; the only strong reference besides running tasks.
    registry: Mutex<BTreeMap<SessionId, Arc<Session>>>,
    /// Creation order for ids and for a stable newest-first listing.
    order: AtomicU64,
    /// The cached "does this interpreter import frida?" answers.
    python: PythonProbe,
}

impl Inner {
    async fn start(self: &Arc<Self>, request: StartRequest) -> Result<SessionInfo, AppError> {
        let request = args::normalize(request)?;
        let cli = self.cli.resolve()?;

        // Render before the script is written: the CLI must never be handed a
        // source with unresolved `{{name}}` placeholders in it.
        let source = script_params::render(&request.script_source, &request.values)?;
        let order = self.order.fetch_add(1, Ordering::Relaxed);
        let id = SessionId::generate(order);
        // Resolved before a child exists: a log file that cannot be created is a
        // startup failure, never a session that runs with no output on disk.
        let log_file = request
            .log_file
            .as_deref()
            .map(|requested| {
                let path = logfile::session_log_path(requested, &request.target, &id);
                logfile::LogWriter::create(
                    self.platform.as_ref(),
                    &path,
                    request.max_log_file_bytes,
                )
                .map(|writer| (path, writer))
            })
            .transpose()?;
        let launch = self.launch(&cli, &request).await;

        let hook = TempScript::write(self.platform.as_ref(), &id, &source)?;
        let mut files = vec![hook];

        let (program, argv) = match &launch {
            Launch::Cli => (cli.clone(), args::build_args(&request, files[0].path())),
            Launch::Bridge { python, runtime } => {
                let runner =
                    TempScript::write_as(self.platform.as_ref(), &id, "py", bridge::RUNNER_SOURCE)?;
                let config = TempScript::write_as(
                    self.platform.as_ref(),
                    &id,
                    "json",
                    &args::bridge_config(&request, files[0].path(), runtime.as_deref()),
                )?;
                let argv = args::bridge_args(runner.path(), config.path());
                files.push(runner);
                files.push(config);

                (python.clone(), argv)
            }
        };

        let mut command = self.platform.command(&program);
        command
            .args(&argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        apply_environment(&mut command, &request);

        let mut child = command
            .spawn()
            .map_err(|error| spawn_failure(&program, &error))?;

        let (Some(stdout), Some(stderr), Some(stdin)) =
            (child.stdout.take(), child.stderr.take(), child.stdin.take())
        else {
            let _ = self.platform.terminate_tree(&mut child);
            return Err(AppError::internal(
                "The Frida process did not provide the pipes a session needs",
            ));
        };

        // The readers join the async runtime here; a registration failure must
        // not leave the just-spawned child behind.
        let (stdout, stderr) = match (
            tokio::process::ChildStdout::from_std(stdout),
            tokio::process::ChildStderr::from_std(stderr),
        ) {
            (Ok(stdout), Ok(stderr)) => (stdout, stderr),
            (stdout, stderr) => {
                let _ = self.platform.terminate_tree(&mut child);
                let error = stdout.err().or_else(|| stderr.err()).map_or_else(
                    || "the pipe is unusable".to_owned(),
                    |error| error.to_string(),
                );
                return Err(AppError::internal(
                    "The Frida process's output pipes could not be read",
                )
                .with_detail(error));
            }
        };

        let mut info = SessionInfo::running(&id, &request);
        info.runner = Some(launch.runner().label().to_owned());
        info.log_file_path = log_file
            .as_ref()
            .map(|(path, _)| path.to_string_lossy().into_owned());

        let session = Arc::new(Session::new(
            id.clone(),
            request,
            info,
            files,
            child,
            Some(stdin),
            launch.runner(),
            order,
            &self.limits,
            log_file.map(|(_, writer)| writer),
        ));

        lock(&self.registry).insert(id, Arc::clone(&session));

        let running = session.snapshot();
        self.emit_updated(&running);
        self.note(
            LogLevel::Info,
            format!(
                "Session {} started: {} {} ({} runner)",
                running.session_id,
                mode_label(running.mode),
                running.target,
                launch.runner().label()
            ),
        );

        let streams = vec![
            self.spawn_stream(
                &session,
                BufReader::with_capacity(stream::READ_BUFFER_BYTES, stdout),
                LogStream::Stdout,
                LogLevel::Info,
            ),
            self.spawn_stream(
                &session,
                BufReader::with_capacity(stream::READ_BUFFER_BYTES, stderr),
                LogStream::Stderr,
                LogLevel::Error,
            ),
        ];

        let engine = Arc::clone(self);
        let supervised = Arc::clone(&session);
        tokio::spawn(async move { engine.supervise(supervised, streams).await });

        Ok(running)
    }

    /// Decides which runner this request can use.
    ///
    /// The bridge is preferred, because it is the only one that can report a pid,
    /// a structured payload, or an RPC result. It is refused — never half-used —
    /// when the CLI has no owning interpreter, that interpreter cannot import
    /// `frida`, or the caller passed a flag only the CLI understands.
    async fn launch(self: &Arc<Self>, cli: &Path, request: &StartRequest) -> Launch {
        let Some(runtime) = args::bridge_runtime(&request.extra_args) else {
            return Launch::Cli;
        };
        let Some(python) = bridge::find_sibling_python(self.platform.as_ref(), cli) else {
            return Launch::Cli;
        };

        if !self
            .python
            .supports_frida(&self.platform, python.as_path())
            .await
        {
            return Launch::Cli;
        }

        Launch::Bridge { python, runtime }
    }

    async fn stop(self: &Arc<Self>, id: &SessionId) -> Result<SessionInfo, AppError> {
        let session = self.session(id)?;

        self.begin_stop(&session).await;

        if !session.is_finished() {
            // A teardown that overruns the deadline is reported as it stands; the
            // supervisor still owns the cleanup, and the UI already says
            // "stopping".
            let _ = tokio::time::timeout(self.limits.stop_deadline, session.wait_finished()).await;
        }

        Ok(session.snapshot())
    }

    /// Marks a session as stopping and terminates its tree, exactly once.
    ///
    /// The claim and the `stopping` write are one atomic step under the session's
    /// `info` lock, so a stop racing a natural exit either lands first (and the
    /// exit is then reported as `stopped`) or finds a terminal session and does
    /// nothing at all.
    async fn begin_stop(self: &Arc<Self>, session: &Arc<Session>) {
        let Some(stopping) = session.try_mark_stopping() else {
            return;
        };

        self.emit_updated(&stopping);
        // Closing stdin first gives a well-behaved runner the chance to unload,
        // detach, and flush before the tree is killed.
        session.close_stdin();
        self.terminate(session).await;
        self.note(LogLevel::Info, format!("Stopping session {}", session.id));
    }

    /// Terminates the whole process tree through the platform adapter.
    async fn terminate(self: &Arc<Self>, session: &Arc<Session>) {
        let platform = Arc::clone(&self.platform);
        let owned = Arc::clone(session);
        let result = tokio::task::spawn_blocking(move || {
            let mut process = lock(&owned.process);
            match process.as_mut() {
                Some(child) => platform.terminate_tree(child),
                None => Ok(()),
            }
        })
        .await;

        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => self.note(
                LogLevel::Warn,
                format!(
                    "Session {} could not be terminated: {}",
                    session.id, error.message
                ),
            ),
            Err(error) => self.note(
                LogLevel::Warn,
                format!("Session {} termination failed: {error}", session.id),
            ),
        }
    }

    /// Pumps one pipe into the session's ring until end of stream.
    fn spawn_stream<R>(
        self: &Arc<Self>,
        session: &Arc<Session>,
        reader: BufReader<R>,
        stream: LogStream,
        level: LogLevel,
    ) -> JoinHandle<()>
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
    {
        let engine = Arc::clone(self);
        let session = Arc::clone(session);

        tokio::spawn(async move { engine.pump(session, reader, stream, level).await })
    }

    async fn pump<R>(
        self: Arc<Self>,
        session: Arc<Session>,
        mut reader: BufReader<R>,
        stream: LogStream,
        level: LogLevel,
    ) where
        R: tokio::io::AsyncRead + Unpin,
    {
        loop {
            match stream::read_bounded_line(&mut reader, self.limits.max_line_bytes).await {
                Ok(Some(line)) => self.accept_line(&session, stream, level, line.text),
                Ok(None) => break,
                Err(error) => {
                    self.record(
                        &session,
                        LogStream::System,
                        LogLevel::Error,
                        format!("Session output could not be read: {error}"),
                    );
                    break;
                }
            }
        }
    }

    /// Routes one line to the runner that produced it.
    ///
    /// A bridge line is a protocol frame; anything else it prints is runner noise
    /// and is reported as an error, because the protocol has no other shape. A CLI
    /// line is chrome, a readiness signal, or ordinary script output.
    fn accept_line(&self, session: &Session, stream: LogStream, level: LogLevel, text: String) {
        if session.runner() == Runner::Bridge && stream == LogStream::Stdout {
            if let Some(event) = BridgeEvent::parse(&text) {
                self.handle_bridge_event(session, event);
                return;
            }

            self.record(
                session,
                LogStream::Stderr,
                LogLevel::Error,
                format!("The bridge runner printed an unparseable line: {text}"),
            );
            return;
        }

        if session.runner() == Runner::Cli {
            let ready = stream == LogStream::Stdout && bridge::is_cli_ready_line(&text);
            let failed = bridge::cli_failure_message(&text);

            // A line the CLI printed to *report* a failure is an error even
            // though it arrived on stdout: recording it as info would keep it out
            // of `app:log`, which is where a support bundle looks.
            let level = if failed.is_some() {
                LogLevel::Error
            } else {
                level
            };

            if bridge::is_cli_banner_line(&text) {
                self.record_detail(
                    session,
                    stream,
                    LogLevel::Debug,
                    text,
                    LineDetail {
                        event_type: Some("meta".to_owned()),
                        meta: true,
                        ..LineDetail::plain()
                    },
                );
            } else {
                self.record(session, stream, level, text);
            }

            // Published *after* the line is retained: a caller that sees the
            // readiness change must already find the line that explains it, so a
            // failure never appears in a tab with no cause beside it.
            if let Some(failure) = failed {
                session.mark_attach_failed(failure);
            }
            if ready {
                session.set_ready(ReadyState::Ready);
            }

            return;
        }

        self.record(session, stream, level, text);
    }

    /// Applies one structured frame to the session.
    fn handle_bridge_event(&self, session: &Session, event: BridgeEvent) {
        match event {
            BridgeEvent::Ready { pid, exports } => {
                self.record_detail(
                    session,
                    LogStream::System,
                    LogLevel::Info,
                    describe_ready(pid, &exports),
                    LineDetail {
                        event_type: Some("meta".to_owned()),
                        payload: Some(json!({ "pid": pid, "exports": exports })),
                        meta: true,
                        ..LineDetail::plain()
                    },
                );
                session.mark_ready(pid);
            }
            BridgeEvent::AttachError { message, detail } => {
                let text = match detail.filter(|detail| !detail.trim().is_empty()) {
                    Some(detail) => format!("{message} ({detail})"),
                    None => message.clone(),
                };
                self.record_detail(
                    session,
                    LogStream::Stderr,
                    LogLevel::Error,
                    text,
                    LineDetail {
                        event_type: Some("error".to_owned()),
                        ..LineDetail::plain()
                    },
                );
                session.mark_attach_failed(message);
            }
            BridgeEvent::Log { level, text } => {
                let level = bridge_level(&level);
                self.record_detail(
                    session,
                    LogStream::Stdout,
                    level,
                    text,
                    LineDetail {
                        event_type: Some("log".to_owned()),
                        ..LineDetail::plain()
                    },
                );
            }
            BridgeEvent::Send {
                payload,
                data_base64,
                data_bytes,
                data_truncated,
            } => {
                let message = describe_send(&payload, data_bytes, data_truncated);
                self.record_detail(
                    session,
                    LogStream::Stdout,
                    LogLevel::Info,
                    message,
                    LineDetail {
                        event_type: Some("send".to_owned()),
                        payload: Some(payload),
                        data_base64,
                        meta: false,
                        ..LineDetail::plain()
                    },
                );
            }
            BridgeEvent::Error {
                description,
                stack,
                file_name,
                line_number,
            } => {
                let mut message = description;
                if let (Some(file), Some(line)) = (file_name, line_number) {
                    message.push_str(&format!(" ({file}:{line})"));
                }
                if let Some(stack) = stack.filter(|stack| !stack.trim().is_empty()) {
                    message.push('\n');
                    message.push_str(&stack);
                }

                self.record_detail(
                    session,
                    LogStream::Stderr,
                    LogLevel::Error,
                    message,
                    LineDetail {
                        event_type: Some("error".to_owned()),
                        line_number,
                        ..LineDetail::plain()
                    },
                );
            }
            BridgeEvent::Detached { reason, crash } => {
                if let Some(crash) = crash {
                    lock(&session.info).crash_evidence = Some(crash);
                }

                self.record_detail(
                    session,
                    LogStream::System,
                    LogLevel::Warn,
                    format!("Detached: {reason}"),
                    LineDetail {
                        event_type: Some("detached".to_owned()),
                        ..LineDetail::plain()
                    },
                );

                let updated = session.snapshot();
                self.emit_updated(&updated);
            }
            BridgeEvent::RpcResult {
                id,
                ok,
                result,
                error,
            } => {
                let outcome = if ok {
                    Ok(result.unwrap_or(Value::Null))
                } else {
                    Err(error.unwrap_or_else(|| "the script call failed".to_owned()))
                };

                session.resolve_rpc(&id, outcome);
            }
        }
    }

    /// Appends one line and emits it under the same sequence number.
    fn record(&self, session: &Session, stream: LogStream, level: LogLevel, message: String) {
        self.record_detail(session, stream, level, message, LineDetail::plain());
    }

    /// Appends one line with its structured detail, emits it, and mirrors it.
    ///
    /// Both pumps call this concurrently, so the ring push and the emission share
    /// one lock: an observer of the events and a reader of history see the same
    /// order and the same sequence.
    fn record_detail(
        &self,
        session: &Session,
        stream: LogStream,
        level: LogLevel,
        message: String,
        detail: LineDetail,
    ) {
        let entry = {
            let mut logs = lock(&session.logs);
            logs.push_line(&session.id, stream, level, message, timestamp_now(), detail)
        };

        // `info` after `logs`, never nested: the documented lock order is
        // `info` before `logs`, and this is two sequential acquisitions.
        if !entry.meta {
            lock(&session.info).last_event_at = Some(entry.timestamp.clone());
        }

        let mut event = SessionLog::new(
            entry.session_id.as_str(),
            entry.stream,
            entry.level,
            entry.message.clone(),
        )
        .with_sequence(entry.sequence);

        if let Some(event_type) = entry.event_type.clone() {
            event = event.with_event_type(event_type);
        }
        if let Some(data_base64) = entry.data_base64.clone() {
            event = event.with_data_base64(data_base64);
        }
        if let Some(line_number) = entry.line_number {
            event = event.with_line_number(line_number);
        }
        event.emit(self.sink.as_ref());

        // The file is written from the same entry the ring holds, so the export
        // and the tab can never show different text for one line.
        if let Some(error) = session.append_log(&entry) {
            self.note(
                LogLevel::Warn,
                format!(
                    "Session {} stopped writing its log file: {error}",
                    session.id
                ),
            );
        }

        if !entry.meta && (stream == LogStream::Stderr || level == LogLevel::Error) {
            self.mirror(session, &entry.message);
        }
    }

    /// Copies a failure line into `app:log`, up to [`MIRROR_BUDGET`] per session.
    fn mirror(&self, session: &Session, message: &str) {
        if !session.claim_mirror(MIRROR_BUDGET) {
            return;
        }

        AppLog::new(
            LogLevel::Error,
            format!("{MIRROR_SOURCE_PREFIX}{}", session.id),
            message,
        )
        .emit(self.sink.as_ref());
    }

    /// Waits for the child, drains its pipes, and publishes the final snapshot.
    async fn supervise(self: Arc<Self>, session: Arc<Session>, streams: Vec<JoinHandle<()>>) {
        let status = self.wait_for_exit(&session).await;
        self.drain_streams(streams).await;
        self.finalise(&session, status);
    }

    /// Polls the child until it exits or a terminate call reaped it.
    async fn wait_for_exit(&self, session: &Session) -> Option<ExitStatus> {
        loop {
            let wanted = {
                let mut process = lock(&session.process);
                match process.as_mut() {
                    Some(child) => child.try_wait(),
                    None => return None,
                }
            };

            match wanted {
                Ok(Some(status)) => return Some(status),
                Ok(None) => tokio::time::sleep(self.limits.poll_interval).await,
                Err(_) => return None,
            }
        }
    }

    /// Waits for the pipes to close, then aborts whatever is still reading.
    ///
    /// A grandchild that inherited a pipe can hold it open after its parent died.
    /// Without the abort, one such orphan would keep a supervisor task alive for
    /// as long as it runs.
    async fn drain_streams(&self, streams: Vec<JoinHandle<()>>) {
        let aborts: Vec<_> = streams.iter().map(JoinHandle::abort_handle).collect();
        let drain = async move {
            for handle in streams {
                let _ = handle.await;
            }
        };

        if tokio::time::timeout(self.limits.stream_grace, drain)
            .await
            .is_err()
        {
            for abort in aborts {
                abort.abort();
            }
        }
    }

    /// Records the outcome, releases every resource, and publishes the result.
    ///
    /// The reason is derived from, and the terminal state written to, one
    /// critical section of the session's `info` lock. `stop` cannot interleave
    /// there because `try_mark_stopping` refuses a terminal session, so a session
    /// that already reports `exited`/`failed` can never be reverted to
    /// `stopping`, and no `stopping` event can follow the final one.
    fn finalise(self: &Arc<Self>, session: &Arc<Session>, status: Option<ExitStatus>) {
        let exit_code = status.map(|status| status.code().unwrap_or(-1));

        let stop_was_requested = {
            let mut info = lock(&session.info);

            // A shutdown deadline may have published `cancelled` before this
            // exit was confirmed. The stop was still requested, so the confirmed
            // exit is `stopped` — never a failure the user did not cause.
            let stop_was_requested = info.state == SessionState::Stopping
                || (info.state == SessionState::Failed
                    && info.exit_reason == Some(ExitReason::Cancelled));

            let reason = if stop_was_requested {
                ExitReason::Stopped
            } else if status.is_some_and(|status| status.success()) {
                ExitReason::Completed
            } else {
                ExitReason::Failed
            };

            info.state = if reason == ExitReason::Failed {
                SessionState::Failed
            } else {
                SessionState::Exited
            };
            info.exit_reason = Some(reason);
            info.exit_code = exit_code;
            // A cause the runner already reported is more useful than "the
            // process exited with code 1": keep it, and fall back to the exit
            // sentence only when nothing explained the failure.
            info.error = info.error.take().or_else(|| exit_error(reason, exit_code));
            info.ended_at = Some(timestamp_now());
            info.duration_ms = duration_ms(session.started.elapsed());

            stop_was_requested
        };

        // A session that never attached and then died must say so on the
        // readiness channel: a `wait_ready` caller would otherwise sit until its
        // own timeout, and the reason the exit carried would be lost. A clean
        // exit is left pending — a script that finished its work and exited is
        // not a failed attach.
        if !stop_was_requested
            && session.ready_state() == ReadyState::Pending
            && exit_code.is_some_and(|code| code != 0)
        {
            // The last error line is the cause; the exit sentence the DTO already
            // carries is the fallback, so the readiness channel never reports a
            // failure without the number that explains it.
            let reason = last_error_line(session)
                .or_else(|| lock(&session.info).error.clone())
                .unwrap_or_else(|| {
                    "the Frida process exited before the script attached".to_owned()
                });

            session.mark_attach_failed(reason);
        }

        // No answer can still arrive: fail the waiters instead of letting them
        // reach their own timeout, one by one.
        session.fail_pending_rpc("session ended");

        // The child is reaped; drop the handle so no pipe or process handle
        // outlives the session.
        let _ = lock(&session.process).take();
        session.close_stdin();
        session.close_log_file();
        session.remove_script();
        self.prune_history(&session.id);

        let finished = session.snapshot();
        self.emit_updated(&finished);
        self.note(
            if finished.state == SessionState::Failed {
                LogLevel::Error
            } else {
                LogLevel::Info
            },
            describe_exit(&finished),
        );

        // Announced last: a waiter that returns can already read the final DTO.
        session.finish();
    }

    /// Keeps at most `max_history` completed sessions, never the one just ended.
    fn prune_history(&self, current: &SessionId) {
        let limit = self.limits.max_history.max(1);
        let mut registry = lock(&self.registry);

        let mut completed: Vec<(u64, SessionId)> = registry
            .iter()
            .filter(|(_, session)| session.is_completed())
            .map(|(id, session)| (session.order, id.clone()))
            .collect();

        if completed.len() <= limit {
            return;
        }

        completed.sort_unstable();
        let mut excess = completed.len() - limit;

        for (_, id) in completed {
            if excess == 0 {
                break;
            }
            if id == *current {
                continue;
            }
            registry.remove(&id);
            excess -= 1;
        }
    }

    fn list(&self) -> Vec<SessionInfo> {
        let registry = lock(&self.registry);
        let mut sessions: Vec<(u64, SessionInfo)> = registry
            .values()
            .map(|session| (session.order, session.snapshot()))
            .collect();

        sessions.sort_by_key(|(order, _)| std::cmp::Reverse(*order));

        sessions.into_iter().map(|(_, info)| info).collect()
    }

    fn get(&self, id: &SessionId) -> Option<SessionInfo> {
        self.session(id).ok().map(|session| session.snapshot())
    }

    fn active_for_target(&self, serial: &str, target: &str, pid: Option<u32>) -> Vec<SessionInfo> {
        let serial = serial.trim();
        let target = target.trim();

        let registry = lock(&self.registry);
        let mut active: Vec<(u64, SessionInfo)> = registry
            .values()
            .filter(|session| {
                let info = lock(&session.info);
                let live = matches!(
                    info.state,
                    SessionState::Starting | SessionState::Running | SessionState::Stopping
                );
                let same_serial = info.serial == serial;
                let same_target = (!target.is_empty() && info.target == target)
                    || (pid.is_some() && info.pid == pid);

                live && same_serial && same_target
            })
            .map(|session| (session.order, session.snapshot()))
            .collect();

        active.sort_by_key(|(order, _)| std::cmp::Reverse(*order));

        active.into_iter().map(|(_, info)| info).collect()
    }

    fn attach_crash_evidence(&self, id: &SessionId, evidence: Value) {
        let Ok(session) = self.session(id) else {
            return;
        };

        lock(&session.info).crash_evidence = Some(evidence);
        let updated = session.snapshot();
        self.emit_updated(&updated);
    }

    /// Waits for ready, failed, or ended.
    async fn wait_ready(&self, id: &SessionId, timeout: Duration) -> Result<SessionInfo, AppError> {
        let session = self.session(id)?;
        let started = Instant::now();
        let settle = timeout.min(CLI_SETTLE);

        loop {
            match session.ready_state() {
                ReadyState::Ready => return Ok(session.snapshot()),
                ReadyState::Failed(reason) => {
                    return Err(AppError::new(
                        ErrorCode::TargetNotFound,
                        format!(
                            "Session {id} could not attach to {}",
                            session.request.target
                        ),
                    )
                    .with_detail(reason)
                    .with_recovery(
                        RecoveryAction::new(RecoveryKind::AttachInstead)
                            .with_target(session.request.target.clone()),
                    ))
                }
                ReadyState::Pending => {}
            }

            if session.is_finished() {
                let info = session.snapshot();
                let detail = info.error.clone().unwrap_or_else(|| describe_exit(&info));

                return Err(AppError::new(
                    ErrorCode::SessionExited,
                    format!("Session {id} ended before the script attached"),
                )
                .with_detail(detail));
            }

            // A CLI session has no readiness event. A script that prints nothing
            // produces no output at all, so silence plus a live process is the
            // strongest evidence the CLI can give.
            if session.runner() == Runner::Cli && started.elapsed() >= settle {
                return Ok(session.snapshot());
            }

            if started.elapsed() >= timeout {
                return Err(AppError::new(
                    ErrorCode::TargetNotFound,
                    format!(
                        "Session {id} did not confirm the attach within {} ms",
                        timeout.as_millis()
                    ),
                )
                .with_detail(format!(
                    "runner {} never reported ready",
                    session.runner().label()
                )));
            }

            tokio::time::sleep(READY_POLL).await;
        }
    }

    async fn call_rpc(
        &self,
        id: &SessionId,
        method: &str,
        args: Vec<Value>,
        timeout: Duration,
    ) -> Result<Value, AppError> {
        let session = self.session(id)?;

        let mut command = Map::new();
        command.insert("cmd".to_owned(), json!("rpc"));
        command.insert("method".to_owned(), json!(method));
        command.insert("args".to_owned(), Value::Array(args));

        self.request(&session, command, timeout).await
    }

    async fn eval(&self, id: &SessionId, code: &str, timeout: Duration) -> Result<Value, AppError> {
        let session = self.session(id)?;

        let mut command = Map::new();
        command.insert("cmd".to_owned(), json!("eval"));
        command.insert("code".to_owned(), json!(code));

        self.request(&session, command, timeout).await
    }

    async fn list_rpc_exports(
        &self,
        id: &SessionId,
        timeout: Duration,
    ) -> Result<Vec<String>, AppError> {
        let session = self.session(id)?;

        let mut command = Map::new();
        command.insert("cmd".to_owned(), json!("list_exports"));

        let result = self.request(&session, command, timeout).await?;

        Ok(result
            .as_array()
            .map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Sends one command to a bridge session and waits for its answer.
    async fn request(
        &self,
        session: &Arc<Session>,
        mut command: Map<String, Value>,
        timeout: Duration,
    ) -> Result<Value, AppError> {
        if !session.runner().supports_rpc() {
            return Err(AppError::new(
                ErrorCode::Internal,
                "This session cannot run RPC calls or evaluate JavaScript",
            )
            .with_detail(
                "the session is running on the Frida CLI runner: the Python bridge was used only \
                 when the resolved CLI owns a Python interpreter that can import frida and the \
                 request passed no CLI-only flags",
            ));
        }

        if session.is_completed() || session.is_finished() {
            return Err(AppError::new(
                ErrorCode::SessionExited,
                "The session is no longer running",
            ));
        }

        let request_id = session.next_rpc_id();
        command.insert("id".to_owned(), json!(request_id));

        let line = serde_json::to_string(&Value::Object(command)).map_err(|error| {
            AppError::internal(format!("The session command could not be encoded: {error}"))
        })?;

        let (sender, receiver) = oneshot::channel();
        session.register_rpc(request_id.clone(), sender);

        let owned = Arc::clone(session);
        let write = tokio::task::spawn_blocking(move || owned.write_line(&line)).await;

        match write {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                session.resolve_rpc(&request_id, Err(error.to_string()));
                return Err(AppError::new(
                    ErrorCode::SessionExited,
                    "The session's command pipe is closed",
                )
                .with_detail(error.to_string()));
            }
            Err(error) => {
                session.resolve_rpc(&request_id, Err(error.to_string()));
                return Err(AppError::internal(format!(
                    "The session command task did not finish: {error}"
                )));
            }
        }

        match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(Ok(value))) => Ok(value),
            Ok(Ok(Err(message))) => {
                Err(AppError::new(ErrorCode::Internal, "The script call failed")
                    .with_detail(message))
            }
            Ok(Err(_)) => Err(AppError::new(
                ErrorCode::SessionExited,
                "The session ended before the script call answered",
            )),
            Err(_) => {
                session.resolve_rpc(&request_id, Err("the call timed out".to_owned()));
                Err(AppError::new(
                    ErrorCode::SpawnTimeout,
                    format!(
                        "The script call did not answer within {} ms",
                        timeout.as_millis()
                    ),
                ))
            }
        }
    }

    fn export_logs(
        &self,
        id: &SessionId,
        destination: &Path,
    ) -> Result<LogExportOutcome, AppError> {
        if destination.as_os_str().is_empty() {
            return Err(AppError::new(
                ErrorCode::ParamsInvalid,
                "A log export needs a destination file",
            ));
        }

        let session = self.session(id)?;
        // Anything the pumps appended is on disk before it is copied, so an
        // export of a live session is complete up to the last line it retained.
        session.flush_log();

        let source = lock(&session.info)
            .log_file_path
            .clone()
            .map(PathBuf::from)
            .filter(|path| path.is_file());

        let (lines, bytes) = match source {
            // Copying the file onto itself is a no-op; the answer is still the
            // count that proves the file is complete.
            Some(source) if source == destination => logfile::file_stats(&source)?,
            Some(source) => logfile::copy_log(self.platform.as_ref(), &source, destination)?,
            None => {
                let entries = lock(&session.logs).entries_after(None);
                logfile::write_entries(self.platform.as_ref(), &entries, destination)?
            }
        };

        Ok(LogExportOutcome {
            path: destination.to_string_lossy().into_owned(),
            lines,
            bytes,
        })
    }

    fn clear_history(&self) -> usize {
        let mut registry = lock(&self.registry);
        let before = registry.len();
        registry.retain(|_, session| !session.is_completed());

        before - registry.len()
    }

    async fn stop_all_and_wait(self: &Arc<Self>, timeout: Duration) -> usize {
        let sessions: Vec<Arc<Session>> = {
            let registry = lock(&self.registry);
            registry
                .values()
                .filter(|session| !session.is_finished())
                .cloned()
                .collect()
        };

        for session in &sessions {
            self.begin_stop(session).await;
        }

        let deadline = Instant::now() + timeout;

        for (index, session) in sessions.iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());

            if tokio::time::timeout(remaining, session.wait_finished())
                .await
                .is_err()
            {
                // The deadline won. Delete what is still on disk for every
                // session that has not confirmed its teardown — privacy does not
                // wait for a stuck process — and report the outcome honestly.
                for pending in &sessions[index..] {
                    if pending.is_finished() {
                        continue;
                    }

                    // Privacy cleanup does not depend on who wins the race with
                    // the supervisor, so it happens either way.
                    pending.remove_script();

                    // `mark_cancelled` refuses a terminal session: a session that
                    // exited cleanly while an earlier one stalled keeps its real
                    // verdict instead of being relabelled as cancelled.
                    if let Some(cancelled) = pending.mark_cancelled() {
                        self.emit_updated(&cancelled);
                    }
                }
                self.note(
                    LogLevel::Warn,
                    "Shutting down did not finish every session before the deadline",
                );
                break;
            }
        }

        sessions.len()
    }

    /// Stops the session if needed, waits once, then reinjects.
    ///
    /// One deadline, not two: a teardown that overruns it is an error, never a
    /// reason to start a second process beside the one still attached.
    async fn restart(
        self: &Arc<Self>,
        id: &SessionId,
        overrides: RestartOverrides,
    ) -> Result<SessionInfo, AppError> {
        let session = self.session(id)?;
        let mut request = session.request.clone();

        if !session.is_finished() {
            self.begin_stop(&session).await;

            let deadline = self.limits.stop_deadline;
            let confirmed = tokio::time::timeout(deadline, session.wait_finished()).await;

            if confirmed.is_err() || !session.is_finished() {
                return Err(AppError::new(
                    ErrorCode::SpawnTimeout,
                    format!(
                        "Session {id} did not stop within {} ms, so it was not restarted: two Frida processes must never attach to one target",
                        deadline.as_millis()
                    ),
                )
                .with_recovery(RecoveryAction::new(RecoveryKind::Retry).with_target(id.as_str())));
            }
        }

        overrides.apply(&mut request);
        self.start(request).await
    }

    fn session(&self, id: &SessionId) -> Result<Arc<Session>, AppError> {
        lock(&self.registry)
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::session_not_found(id.as_str()))
    }

    fn emit_updated(&self, info: &SessionInfo) {
        // A DTO of plain values always serialises; a null payload rather than a
        // panic keeps telemetry best-effort, as §6.4 requires.
        let payload = serde_json::to_value(info).unwrap_or(serde_json::Value::Null);

        SessionUpdated::new(payload).emit(self.sink.as_ref());
    }

    fn note(&self, level: LogLevel, message: impl Into<String>) {
        AppLog::new(level, SOURCE, message).emit(self.sink.as_ref());
    }
}

/// Adds the UTF-8 environment every Frida child needs, then the caller's own.
///
/// Python on Windows defaults its standard streams to the console code page, so a
/// script that logs Chinese text dies with `UnicodeEncodeError` inside the
/// transport thread — which Frida reports as a dead session. The variables are set
/// on both runners, because the CLI *is* a Python program too.
fn apply_environment(command: &mut std::process::Command, request: &StartRequest) {
    command.env("PYTHONIOENCODING", "utf-8");
    command.env("PYTHONUTF8", "1");

    for (key, value) in &request.env {
        command.env(key, value);
    }
}

/// The label a lifecycle line uses for the injection mode.
fn mode_label(mode: InjectMode) -> &'static str {
    match mode {
        InjectMode::Attach => "attach",
        InjectMode::Spawn => "spawn",
    }
}

/// The frame text a `send()` payload and its binary argument become.
fn describe_send(payload: &Value, data_bytes: usize, truncated: bool) -> String {
    let text = serde_json::to_string(payload).unwrap_or_else(|_| payload.to_string());

    match (data_bytes, truncated) {
        (0, _) => text,
        (bytes, true) => {
            let kept = bridge::MAX_DATA_BYTES;
            format!("{text} [binary: {bytes} bytes, first {kept} kept]")
        }
        (bytes, false) => format!("{text} [binary: {bytes} bytes]"),
    }
}

/// The line a `ready` frame records.
fn describe_ready(pid: Option<u32>, exports: &[String]) -> String {
    let attached = pid.map_or_else(
        || "Script loaded".to_owned(),
        |pid| format!("Script loaded · attached to pid {pid}"),
    );

    if exports.is_empty() {
        attached
    } else {
        format!("{attached} · exports: {}", exports.join(", "))
    }
}

/// The severity a bridge log frame's level maps to.
fn bridge_level(level: &str) -> LogLevel {
    match level.trim().to_ascii_lowercase().as_str() {
        "error" => LogLevel::Error,
        "warning" | "warn" => LogLevel::Warn,
        "debug" => LogLevel::Debug,
        _ => LogLevel::Info,
    }
}

/// The last error-level line a session retained, which explains a failed run.
fn last_error_line(session: &Session) -> Option<String> {
    let logs = lock(&session.logs);
    logs.entries_after(None)
        .into_iter()
        .rev()
        .find(|entry| entry.level == LogLevel::Error && !entry.meta)
        .map(|entry| entry.message)
}

/// The user-facing explanation a failed session carries; `None` otherwise.
fn exit_error(reason: ExitReason, exit_code: Option<i32>) -> Option<String> {
    match (reason, exit_code) {
        (ExitReason::Failed, Some(code)) => {
            Some(format!("The Frida process exited with code {code}"))
        }
        (ExitReason::Failed, None) => {
            Some("The Frida process ended without reporting an exit code".to_owned())
        }
        _ => None,
    }
}

/// The sentence an `app:log` line reports for an ended session.
fn describe_exit(info: &SessionInfo) -> String {
    match (info.exit_reason, info.exit_code) {
        (Some(ExitReason::Stopped), _) => format!("Session {} stopped", info.session_id),
        (Some(ExitReason::Completed), _) => format!("Session {} completed", info.session_id),
        (Some(ExitReason::Failed), Some(code)) => {
            format!("Session {} failed with exit code {code}", info.session_id)
        }
        (Some(ExitReason::Failed), None) => format!("Session {} failed", info.session_id),
        (Some(ExitReason::Cancelled), _) => {
            format!("Session {} was cancelled at shutdown", info.session_id)
        }
        (None, _) => format!("Session {} ended", info.session_id),
    }
}

/// A spawn failure names the executable and the OS error, never a full path.
fn spawn_failure(cli: &Path, error: &std::io::Error) -> AppError {
    let name = cli.file_name().map_or_else(
        || "frida".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );

    AppError::new(
        ErrorCode::Internal,
        "The Frida process could not be started",
    )
    .with_detail(format!("{name}: {error}"))
}
