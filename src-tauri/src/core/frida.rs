//! `frida` — the concurrent multi-session engine (docs/ARCHITECTURE.md §4.4).
//!
//! One module owns everything between "the user pressed Inject" and "the script
//! ran, ended, and left nothing behind". Five calls replace the whole lifecycle:
//! [`Frida::start`], [`Frida::stop`], [`Frida::restart`], [`Frida::list`], and
//! [`Frida::logs`], plus [`Frida::clear_history`] and
//! [`Frida::stop_all_and_wait`] for history and shutdown.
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
//!   removes the temp script, and only then reports the final `session:updated`.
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

use tokio::io::BufReader;
use tokio::task::JoinHandle;

use crate::core::script_params;
use crate::core::toolchain::{Tool, Toolchain};
use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};
use crate::events::{
    AppLog, EventPayload, EventSink, LogLevel, LogStream, SessionLog, SessionState, SessionUpdated,
};
use crate::platform::Platform;

mod args;
mod model;
mod session;
mod stream;
mod temp;
#[cfg(test)]
mod tests;

pub use model::{
    ExitReason, InjectMode, SessionId, SessionInfo, SessionLogEntry, StartRequest, TargetKind,
};

use model::{duration_ms, timestamp_now};
use session::{lock, Session};
use temp::TempScript;

/// Log source every session lifecycle line carries.
const SOURCE: &str = "frida";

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
        self.inner.restart(id).await
    }

    /// Every known session, newest first.
    #[must_use]
    pub fn list(&self) -> Vec<SessionInfo> {
        self.inner.list()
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
        let script = TempScript::write(self.platform.as_ref(), &id, &source)?;
        let argv = args::build_args(&request, script.path());

        let mut command = self.platform.command(&cli);
        command
            .args(&argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command
            .spawn()
            .map_err(|error| spawn_failure(&cli, &error))?;

        let (Some(stdout), Some(stderr), Some(stdin)) =
            (child.stdout.take(), child.stderr.take(), child.stdin.take())
        else {
            let _ = self.platform.terminate_tree(&mut child);
            return Err(AppError::internal(
                "The Frida CLI did not provide the pipes a session needs",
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
                return Err(
                    AppError::internal("The Frida CLI's output pipes could not be read")
                        .with_detail(error),
                );
            }
        };

        let info = SessionInfo::running(&id, &request);
        let session = Arc::new(Session::new(
            id.clone(),
            request,
            info,
            script,
            child,
            Some(stdin),
            order,
            &self.limits,
        ));

        lock(&self.registry).insert(id, Arc::clone(&session));

        let running = session.snapshot();
        self.emit_updated(&running);
        self.note(
            LogLevel::Info,
            format!(
                "Session {} started: {} {}",
                running.session_id,
                mode_label(running.mode),
                running.target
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
        // Closing stdin first gives a well-behaved CLI the chance to detach and
        // flush before the tree is killed.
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
                Ok(Some(line)) => self.record(&session, stream, level, line.text),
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

    /// Appends one line and emits it under the same sequence number.
    ///
    /// Both pumps call this concurrently, so the ring push and the emission share
    /// one lock: an observer of the events and a reader of history see the same
    /// order and the same sequence.
    fn record(&self, session: &Session, stream: LogStream, level: LogLevel, message: String) {
        let mut logs = lock(&session.logs);
        let entry = logs.push(&session.id, stream, level, message, timestamp_now());

        SessionLog::new(
            entry.session_id.as_str(),
            entry.stream,
            entry.level,
            entry.message.clone(),
        )
        .with_sequence(entry.sequence)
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

        {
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
            info.error = exit_error(reason, exit_code);
            info.ended_at = Some(timestamp_now());
            info.duration_ms = duration_ms(session.started.elapsed());
        }

        // The child is reaped; drop the handle so no pipe or process handle
        // outlives the session.
        let _ = lock(&session.process).take();
        session.close_stdin();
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
    /// reason to start a second CLI beside the one still attached.
    async fn restart(self: &Arc<Self>, id: &SessionId) -> Result<SessionInfo, AppError> {
        let session = self.session(id)?;
        let request = session.request.clone();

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

        self.start(request).await
    }

    fn session(&self, id: &SessionId) -> Result<Arc<Session>, AppError> {
        lock(&self.registry)
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::session_not_found(id.as_str()))
    }

    fn emit_updated(&self, info: &SessionInfo) {
        // A DTO of plain strings and integers always serialises; a null payload
        // rather than a panic keeps telemetry best-effort, as §6.4 requires.
        let payload = serde_json::to_value(info).unwrap_or(serde_json::Value::Null);

        SessionUpdated::new(payload).emit(self.sink.as_ref());
    }

    fn note(&self, level: LogLevel, message: impl Into<String>) {
        AppLog::new(level, SOURCE, message).emit(self.sink.as_ref());
    }
}

/// The label a lifecycle line uses for the injection mode.
fn mode_label(mode: InjectMode) -> &'static str {
    match mode {
        InjectMode::Attach => "attach",
        InjectMode::Spawn => "spawn",
    }
}

/// The user-facing explanation a failed session carries; `None` otherwise.
fn exit_error(reason: ExitReason, exit_code: Option<i32>) -> Option<String> {
    match (reason, exit_code) {
        (ExitReason::Failed, Some(code)) => Some(format!("The Frida CLI exited with code {code}")),
        (ExitReason::Failed, None) => {
            Some("The Frida CLI ended without reporting an exit code".to_owned())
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

    AppError::new(ErrorCode::Internal, "The Frida CLI could not be started")
        .with_detail(format!("{name}: {error}"))
}
