//! Per-session state: the snapshot, the bounded history, and the process handle.
//!
//! One [`Session`] is the whole lifetime of one Frida CLI child. It is shared by
//! the registry, the two stream pumps, the supervisor, and every stop caller, so
//! each mutable part has its own lock and the lock order is fixed:
//! `info` before `logs`, never the other way round. Nothing here touches Tauri,
//! the filesystem outside [`TempScript`], or another session.

use std::process::Child;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use tokio::sync::watch;

use super::model::{duration_ms, timestamp_now, ExitReason};
use super::stream::LogRing;
use super::temp::TempScript;
use super::{Limits, SessionId, SessionInfo, SessionState, StartRequest};

/// A session the registry, the pumps, and the supervisor all reference.
#[derive(Debug)]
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
    /// Monotonic creation order, used for a stable newest-first listing.
    pub(super) order: u64,
    /// Start instant, for `durationMs`.
    pub(super) started: Instant,
    /// The materialised script; its drop is the last-resort cleanup.
    script: TempScript,
    /// Broadcast of "the session is fully torn down".
    finished: watch::Sender<bool>,
}

impl Session {
    /// Builds a session for a child that has just been spawned.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        id: SessionId,
        request: StartRequest,
        info: SessionInfo,
        script: TempScript,
        process: Child,
        stdin: Option<std::process::ChildStdin>,
        order: u64,
        limits: &Limits,
    ) -> Self {
        let (finished, _) = watch::channel(false);

        Self {
            id,
            request,
            info: Mutex::new(info),
            logs: Mutex::new(LogRing::new(limits.max_log_entries, limits.max_log_bytes)),
            process: Mutex::new(Some(process)),
            stdin: Mutex::new(stdin),
            order,
            started: Instant::now(),
            script,
            finished,
        }
    }

    /// The current DTO, with the retained log count read from the ring.
    pub(super) fn snapshot(&self) -> SessionInfo {
        let mut info = lock(&self.info).clone();
        info.log_count = lock(&self.logs).len();

        info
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

    /// Drops the stdin handle, which tells a well-behaved CLI to shut down.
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

    /// Removes the temp script and its process directory. Idempotent.
    pub(super) fn remove_script(&self) {
        self.script.remove();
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
            log_count: 2,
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
}
