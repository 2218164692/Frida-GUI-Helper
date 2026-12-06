//! Per-session state: the snapshot, the bounded history, and the process handle.
//!
//! One [`Session`] is the whole lifetime of one Frida child. It is shared by the
//! registry, the two stream pumps, the supervisor, and every stop caller, so
//! each mutable part has its own lock and the lock order is fixed:
//! `info` before `logs`, never the other way round. Nothing here touches Tauri,
//! the filesystem outside [`TempScript`], or another session.
//!
//! One more piece of state lives here, and it is the reason the structured runner
//! exists: [`ReadyState`]. "The process was spawned" is not "the script is
//! attached", and a user who is told "running" while attach silently failed has
//! been lied to. The pumps and the supervisor publish attach outcomes here, and
//! [`super::Frida::wait_ready`] waits on it.

use std::collections::HashMap;
use std::process::Child;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use serde_json::Value;
use tokio::sync::oneshot;
use tokio::sync::watch;

use super::logfile::LogWriter;
use super::model::{duration_ms, timestamp_now, ExitReason};
use super::stream::LogRing;
use super::temp::TempScript;
use super::{Limits, SessionId, SessionInfo, SessionLogEntry, SessionState, StartRequest};

/// How a session's child was started, which decides what it can answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Runner {
    /// The embedded Python runner: structured events, RPC, and eval.
    Bridge,
    /// The plain `frida` CLI: banner lines, Python `repr()` payloads, no RPC.
    Cli,
}

impl Runner {
    /// The label the DTO carries.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Bridge => "bridge",
            Self::Cli => "cli",
        }
    }

    /// Whether the runner understands stdin commands.
    pub(super) fn supports_rpc(self) -> bool {
        self == Self::Bridge
    }
}

/// How far the attach of one session has got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ReadyState {
    /// The child was spawned; the script is not attached yet.
    Pending,
    /// The script loaded and the session is live.
    Ready,
    /// The attach, spawn, or script load failed, with the reason.
    Failed(String),
}

/// The result of one pending RPC call, as the frame parser described it.
pub(super) type RpcOutcome = Result<Value, String>;

/// A session the registry, the pumps, and the supervisor all reference.
pub(super) struct Session {
    /// Identity; never changes, so output can never be attributed elsewhere.
    pub(super) id: SessionId,
    /// The original request, immutable, used verbatim by `restart`.
    pub(super) request: StartRequest,
    /// Lifecycle fields, guarded because stop and exit both update them.
    pub(super) info: Mutex<SessionInfo>,
    /// Retained output, guarded because two pumps append concurrently.
    pub(super) logs: Mutex<LogRing>,
    /// The child, kept so termination can reach its whole tree.
    pub(super) process: Mutex<Option<Child>>,
    /// The child's stdin; closing it is the first, gentlest stop signal.
    stdin: Mutex<Option<std::process::ChildStdin>>,
    /// Which runner owns the child.
    runner: Runner,
    /// How far the attach got, broadcast to every `wait_ready` caller.
    ready: watch::Sender<ReadyState>,
    /// RPC calls the runner has not answered yet, keyed by request id.
    pending: Mutex<HashMap<String, oneshot::Sender<RpcOutcome>>>,
    /// Monotonic RPC request id, so two calls can never share one answer.
    rpc_seq: AtomicU64,
    /// Lines mirrored into `app:log`, capped per session.
    mirrored: Mutex<usize>,
    /// Monotonic creation order, used for a stable newest-first listing.
    pub(super) order: u64,
    /// Start instant, for `durationMs`.
    pub(super) started: Instant,
    /// The materialised files: the hook script, and in bridge mode the runner and
    /// its configuration. Their drop is the last-resort cleanup.
    scripts: Vec<TempScript>,
    /// The complete output file, when the request asked for one.
    log_file: Mutex<Option<LogWriter>>,
    /// Broadcast of "the session is fully torn down".
    finished: watch::Sender<bool>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("id", &self.id)
            .field("runner", &self.runner)
            .field("order", &self.order)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Builds a session for a child that has just been spawned.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        id: SessionId,
        request: StartRequest,
        info: SessionInfo,
        scripts: Vec<TempScript>,
        process: Child,
        stdin: Option<std::process::ChildStdin>,
        runner: Runner,
        order: u64,
        limits: &Limits,
        log_file: Option<LogWriter>,
    ) -> Self {
        let (finished, _) = watch::channel(false);
        let (ready, _) = watch::channel(ReadyState::Pending);

        Self {
            id,
            request,
            info: Mutex::new(info),
            logs: Mutex::new(LogRing::new(limits.max_log_entries, limits.max_log_bytes)),
            process: Mutex::new(Some(process)),
            stdin: Mutex::new(stdin),
            runner,
            ready,
            pending: Mutex::new(HashMap::new()),
            rpc_seq: AtomicU64::new(0),
            mirrored: Mutex::new(0),
            order,
            started: Instant::now(),
            scripts,
            log_file: Mutex::new(log_file),
            finished,
        }
    }

    /// Appends one retained line to this session's log file, when it has one.
    ///
    /// Returns the failure that stopped the file, exactly once: the writer is
    /// dropped on the first error, so a full disk cannot turn every following
    /// line into the same warning. A failed write never fails the session — the
    /// retained ring and the event stream are unaffected.
    pub(super) fn append_log(&self, entry: &SessionLogEntry) -> Option<std::io::Error> {
        let error = {
            let mut slot = lock(&self.log_file);
            slot.as_mut().and_then(|writer| writer.append(entry).err())
        };

        if error.is_some() {
            let _ = lock(&self.log_file).take();
        }

        error
    }

    /// Pushes every buffered log byte to disk.
    pub(super) fn flush_log(&self) {
        if let Some(writer) = lock(&self.log_file).as_mut() {
            writer.flush();
        }
    }

    /// Closes the log file, which is what a finished session does.
    pub(super) fn close_log_file(&self) {
        if let Some(mut writer) = lock(&self.log_file).take() {
            writer.flush();
        }
    }

    /// The current DTO, with the retained log count read from the ring.
    pub(super) fn snapshot(&self) -> SessionInfo {
        let mut info = lock(&self.info).clone();
        info.log_count = lock(&self.logs).len();

        info
    }

    /// Which runner owns this session.
    pub(super) fn runner(&self) -> Runner {
        self.runner
    }

    /// How far the attach got.
    pub(super) fn ready_state(&self) -> ReadyState {
        self.ready.borrow().clone()
    }

    /// Publishes the attach outcome, unless one was already published.
    ///
    /// `Failed` is terminal for this state: a frame that arrives after a failure
    /// must not turn a session the user was told about into a healthy one.
    pub(super) fn set_ready(&self, state: ReadyState) {
        let publish = {
            let current = self.ready.borrow();
            match &*current {
                ReadyState::Failed(_) => false,
                ReadyState::Ready => state != ReadyState::Ready,
                ReadyState::Pending => true,
            }
        };

        if publish {
            let _ = self.ready.send_replace(state);
        }
    }

    /// Marks the session ready and records the pid the runner reported.
    pub(super) fn mark_ready(&self, pid: Option<u32>) {
        if let Some(pid) = pid {
            lock(&self.info).pid = Some(pid);
        }
        self.set_ready(ReadyState::Ready);
    }

    /// Records an attach failure on the DTO and on the readiness channel.
    ///
    /// The error text is written to `info.error` so a session that never became
    /// ready explains itself in the tab, not only in the error a `wait_ready`
    /// caller received.
    pub(super) fn mark_attach_failed(&self, message: String) {
        {
            let mut info = lock(&self.info);
            // A terminal verdict already explains the exit code, and that is the
            // more useful sentence; a runner message only fills the gap.
            if info.error.is_none() {
                info.error = Some(message.clone());
            }
        }
        self.set_ready(ReadyState::Failed(message));
    }

    /// The next RPC request id, unique within this session.
    pub(super) fn next_rpc_id(&self) -> String {
        format!("r{}", self.rpc_seq.fetch_add(1, Ordering::Relaxed) + 1)
    }

    /// Registers the waiter for one RPC request id.
    pub(super) fn register_rpc(&self, id: String, waiter: oneshot::Sender<RpcOutcome>) {
        lock(&self.pending).insert(id, waiter);
    }

    /// Completes one RPC call.
    ///
    /// `false` means no waiter was registered: the answer belongs to a call that
    /// already timed out, and its frame is dropped rather than mis-delivered.
    pub(super) fn resolve_rpc(&self, id: &str, outcome: RpcOutcome) -> bool {
        let waiter = lock(&self.pending).remove(id);

        match waiter {
            Some(waiter) => waiter.send(outcome).is_ok(),
            None => false,
        }
    }

    /// Fails every in-flight RPC call, which is what an ending session must do.
    pub(super) fn fail_pending_rpc(&self, reason: &str) {
        let waiters: Vec<oneshot::Sender<RpcOutcome>> = lock(&self.pending)
            .drain()
            .map(|(_, waiter)| waiter)
            .collect();

        for waiter in waiters {
            let _ = waiter.send(Err(reason.to_owned()));
        }
    }

    /// Records a line that was mirrored into `app:log`, returning whether the
    /// per-session mirror budget still allows one.
    pub(super) fn claim_mirror(&self, budget: usize) -> bool {
        let mut used = lock(&self.mirrored);

        if *used >= budget {
            return false;
        }
        *used += 1;

        true
    }

    /// Claims the teardown, exactly once, and returns the snapshot to emit.
    ///
    /// `None` means the session is already `stopping`, `exited`, or `failed` —
    /// including the window in which the supervisor has written the terminal
    /// state but has not yet signalled [`Session::finish`]. A stop that lands in
    /// that window must never push the session back to
    /// [`SessionState::Stopping`], so the state check and the state write share
    /// one critical section, and nothing outside this method writes `stopping`.
    pub(super) fn try_mark_stopping(&self) -> Option<SessionInfo> {
        {
            let mut info = lock(&self.info);

            match info.state {
                SessionState::Starting | SessionState::Running => {
                    info.state = SessionState::Stopping;
                }
                SessionState::Stopping | SessionState::Exited | SessionState::Failed => {
                    return None;
                }
            }
        }

        Some(self.snapshot())
    }

    /// Records a shutdown that gave up before the process confirmed its exit.
    ///
    /// Reported as [`SessionState::Failed`] with `ExitReason::Cancelled`: the
    /// engine cannot claim a clean stop it never observed, and a supervisor that
    /// finishes later replaces this with the real outcome.
    ///
    /// `None` means the session already reached a terminal state, so the caller
    /// must not relabel it: a shutdown deadline must never rewrite a session that
    /// exited cleanly into a cancellation.
    ///
    /// A cancellation published here is provisional — the stop was requested, so
    /// a supervisor that later confirms the exit reports it as `stopped`.
    pub(super) fn mark_cancelled(&self) -> Option<SessionInfo> {
        {
            let mut info = lock(&self.info);

            if !apply_cancellation(
                &mut info,
                timestamp_now(),
                duration_ms(self.started.elapsed()),
            ) {
                return None;
            }
        }

        Some(self.snapshot())
    }

    /// Writes one command line to the child's stdin and flushes it.
    ///
    /// Blocking on purpose: writing to a pipe can block, so the engine calls this
    /// from the blocking pool rather than from an async worker.
    pub(super) fn write_line(&self, line: &str) -> std::io::Result<()> {
        use std::io::Write;

        let payload = format!(
            "{line}
"
        );
        let mut stdin = lock(&self.stdin);

        let Some(pipe) = stdin.as_mut() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "the session has no command pipe",
            ));
        };

        pipe.write_all(payload.as_bytes())?;
        pipe.flush()
    }

    /// Drops the stdin handle, which tells a well-behaved runner to shut down.
    pub(super) fn close_stdin(&self) {
        let _ = lock(&self.stdin).take();
    }

    /// Whether the session is no longer starting or running.
    pub(super) fn is_completed(&self) -> bool {
        matches!(
            lock(&self.info).state,
            SessionState::Exited | SessionState::Failed
        )
    }

    /// Whether the whole teardown (process, pumps, script) has finished.
    pub(super) fn is_finished(&self) -> bool {
        *self.finished.borrow()
    }

    /// Waits until the teardown finished; immediate when it already did.
    pub(super) async fn wait_finished(&self) {
        let mut receiver = self.finished.subscribe();
        // A closed channel means the session object itself is gone, which is the
        // same observable outcome: nothing is running under it any more.
        let _ = receiver.wait_for(|done| *done).await;
    }

    /// Announces the teardown to every waiter.
    ///
    /// `send_replace`, not `send`: a session that finishes while nothing is
    /// waiting has no receivers, and `send` refuses to store a value then, which
    /// would leave `is_finished` lying to the next `stop` caller.
    pub(super) fn finish(&self) {
        self.finished.send_replace(true);
    }

    /// Removes every materialised file. Idempotent.
    pub(super) fn remove_script(&self) {
        for script in &self.scripts {
            script.remove();
        }
    }
}

/// Writes the cancellation into `info`, unless it already reached a terminal state.
///
/// Returns whether anything was written. `exited` and `failed` are terminal: a
/// shutdown deadline may delete a cleanly finished session's script, but it must
/// never rewrite the verdict the supervisor already published — the shutdown
/// deadline is not evidence about how a process ended.
fn apply_cancellation(info: &mut SessionInfo, ended_at: String, duration_ms: u64) -> bool {
    if matches!(info.state, SessionState::Exited | SessionState::Failed) {
        return false;
    }

    info.state = SessionState::Failed;
    info.exit_reason = Some(ExitReason::Cancelled);
    info.error = Some("The session did not confirm its exit before the deadline".to_owned());
    info.ended_at = Some(ended_at);
    info.duration_ms = duration_ms;

    true
}

/// Locks a mutex, recovering from a poisoned guard.
///
/// A panic in a stream pump must not make the session un-stoppable: the data the
/// lock protects is a log ring and a DTO, both of which are consistent after any
/// single push.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ended(state: SessionState) -> SessionInfo {
        SessionInfo {
            session_id: SessionId::from("s-1"),
            serial: "R58M1234AB".to_owned(),
            remote_host: None,
            mode: super::super::InjectMode::Attach,
            target_kind: super::super::TargetKind::Pid,
            target: "4242".to_owned(),
            script_name: "custom-script".to_owned(),
            state,
            started_at: "2024-01-01T00:00:00.000Z".to_owned(),
            ended_at: Some("2024-01-01T00:00:01.000Z".to_owned()),
            duration_ms: 1_000,
            exit_reason: Some(ExitReason::Completed),
            exit_code: Some(0),
            error: None,
            pid: Some(4242),
            script_id: None,
            values: Default::default(),
            last_event_at: None,
            runner: Some("bridge".to_owned()),
            crash_evidence: None,
            log_count: 2,
            log_file_path: None,
        }
    }

    #[test]
    fn a_terminal_session_is_never_relabelled_cancelled() {
        // The regression: the shutdown deadline used to write cancelled over the
        // verdict of a session that had already exited cleanly, leaving an
        // `exitCode` that contradicted its `exitReason`.
        for state in [SessionState::Exited, SessionState::Failed] {
            let mut info = ended(state);
            let before = info.clone();

            let written =
                apply_cancellation(&mut info, "2024-01-01T00:00:09.000Z".to_owned(), 9_000);

            assert!(!written, "{state:?} must be terminal");
            assert_eq!(info, before, "{state:?} must not be rewritten");
        }
    }

    #[test]
    fn an_unconfirmed_session_is_marked_cancelled_once() {
        for state in [
            SessionState::Starting,
            SessionState::Running,
            SessionState::Stopping,
        ] {
            let mut info = ended(state);
            info.ended_at = None;
            info.exit_reason = None;
            info.exit_code = None;

            let written =
                apply_cancellation(&mut info, "2024-01-01T00:00:09.000Z".to_owned(), 9_000);

            assert!(written, "{state:?} is not terminal yet");
            assert_eq!(info.state, SessionState::Failed);
            assert_eq!(info.exit_reason, Some(ExitReason::Cancelled));
            assert!(
                info.exit_code.is_none(),
                "a cancellation invents no exit code"
            );
            assert_eq!(info.ended_at.as_deref(), Some("2024-01-01T00:00:09.000Z"));
            assert_eq!(info.duration_ms, 9_000);
        }
    }

    #[test]
    fn a_runner_labels_itself_and_only_the_bridge_understands_commands() {
        assert_eq!(Runner::Bridge.label(), "bridge");
        assert_eq!(Runner::Cli.label(), "cli");
        assert!(Runner::Bridge.supports_rpc());
        assert!(!Runner::Cli.supports_rpc());
    }
}
