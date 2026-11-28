//! Offline fixtures for the `adb` and `preflight` suites.
//!
//! A test composes three fakes: an isolated platform (its own cache, config,
//! and PATH), a recording event sink, and the [`FakeExecutor`] below, which
//! replays scripted answers instead of spawning a phone's `adb`. Nothing here
//! touches the network, a device, or the developer's own toolchain.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sha2::{Digest, Sha256};

use super::exec::{CommandExecutor, CommandOutput, CommandSpec, ExecutorFuture};
use super::{Adb, Timing};
use crate::core::toolchain::{Abi, ServerCache, Toolchain, ToolchainConfig};
use crate::error::{AppError, ErrorCode};
use crate::events::{EventSink, RecordingEventSink};
use crate::platform::fake::{FakePlatform, ProbeResponse};

/// What `adb version` reports in these tests.
pub(crate) const ADB_VERSION: &str = "Android Debug Bridge version 1.0.41";

/// What `frida --version` reports in these tests.
pub(crate) const FRIDA_VERSION: &str = "17.16.4";

/// The serial every fixture device answers to.
pub(crate) const SERIAL: &str = "R58M1234AB";

/// One scripted `adb` answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reply {
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
    /// Exit code.
    pub exit_code: i32,
}

impl Reply {
    /// An answer that succeeded with `stdout`.
    pub(crate) fn ok(stdout: impl Into<String>) -> Self {
        Self {
            stdout: stdout.into(),
            stderr: String::new(),
            exit_code: 0,
        }
    }

    /// A failure that printed `stderr` and exited non-zero.
    pub(crate) fn fail(stderr: impl Into<String>) -> Self {
        Self {
            stdout: String::new(),
            stderr: stderr.into(),
            exit_code: 1,
        }
    }

    /// A failure with no message: what `pidof` does when nothing matches.
    pub(crate) fn silent() -> Self {
        Self {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 1,
        }
    }
}

/// One rule: a substring (or, with a leading `=`, an exact line) and its answers.
#[derive(Debug)]
struct Route {
    needle: String,
    replies: VecDeque<Reply>,
}

/// A [`CommandExecutor`] that replays scripted answers and records every call.
///
/// Rules are consulted in registration order, so the first match wins: register
/// the narrow rule first (`ps -A | grep`) before the broad one (`ps`). The last
/// answer of a rule repeats, and a rule with several answers consumes them from
/// the front, which is how a test scripts "fails once, then succeeds".
#[derive(Debug, Default)]
pub(crate) struct FakeExecutor {
    routes: Mutex<Vec<Route>>,
    calls: Mutex<Vec<String>>,
}

impl FakeExecutor {
    /// A fake with no rules yet.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Answers every command whose rendered line contains `needle`.
    pub(crate) fn reply(&self, needle: impl Into<String>, reply: Reply) -> &Self {
        self.replies(needle, [reply])
    }

    /// Answers with `replies` in order, repeating the last one afterwards.
    pub(crate) fn replies(
        &self,
        needle: impl Into<String>,
        replies: impl IntoIterator<Item = Reply>,
    ) -> &Self {
        self.lock(&self.routes).push(Route {
            needle: needle.into(),
            replies: replies.into_iter().collect(),
        });
        self
    }

    /// Every command line this fake was asked about, in order.
    pub(crate) fn calls(&self) -> Vec<String> {
        self.lock(&self.calls).clone()
    }

    /// How many commands contained `needle`.
    pub(crate) fn count(&self, needle: &str) -> usize {
        self.calls()
            .iter()
            .filter(|call| call.contains(needle))
            .count()
    }

    /// Whether any command contained `needle`.
    pub(crate) fn saw(&self, needle: &str) -> bool {
        self.count(needle) > 0
    }

    fn answer(&self, spec: &CommandSpec) -> Result<CommandOutput, AppError> {
        let line = spec.display();
        self.lock(&self.calls).push(line.clone());

        let mut routes = self.lock(&self.routes);
        for route in routes.iter_mut() {
            let matched = match route.needle.strip_prefix('=') {
                Some(exact) => line == exact,
                None => line.contains(&route.needle),
            };
            if !matched {
                continue;
            }

            let reply = match route.replies.len() {
                0 => continue,
                1 => route.replies.front().cloned(),
                _ => route.replies.pop_front(),
            };

            let Some(reply) = reply else { continue };
            return Ok(CommandOutput::new(
                reply.stdout,
                reply.stderr,
                reply.exit_code,
            ));
        }

        Err(AppError::new(
            ErrorCode::Internal,
            format!("the fake executor has no answer for: {line}"),
        ))
    }

    fn lock<'a, T>(&self, mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl CommandExecutor for FakeExecutor {
    fn execute(&self, spec: CommandSpec) -> ExecutorFuture<'_> {
        let answer = self.answer(&spec);

        Box::pin(async move { answer })
    }
}

/// An isolated toolchain, transport, and scripted `adb`.
pub(crate) struct Harness {
    platform: Arc<FakePlatform>,
    sink: Arc<RecordingEventSink>,
    toolchain: Arc<Toolchain>,
    executor: Arc<FakeExecutor>,
}

impl Harness {
    /// A harness whose `adb` and `frida` resolve from an isolated PATH.
    pub(crate) fn new() -> Self {
        let platform = Arc::new(FakePlatform::new());
        platform.set_probe("adb", ProbeResponse::Ok(ADB_VERSION.to_owned()));
        platform.set_probe("frida", ProbeResponse::Ok(FRIDA_VERSION.to_owned()));

        let adb = platform.write_executable("bin", "adb");
        let _ = platform.write_executable("bin", "frida");
        platform.set_path([adb.parent().expect("the bin directory")]);

        let sink = Arc::new(RecordingEventSink::new());
        let toolchain = Arc::new(
            Toolchain::new(platform.clone(), ToolchainConfig::default())
                .with_sink(Arc::clone(&sink) as Arc<dyn EventSink>),
        );

        Self {
            platform,
            sink,
            toolchain,
            executor: Arc::new(FakeExecutor::new()),
        }
    }

    /// A harness whose PATH holds no `adb`, for the "toolchain is missing" case.
    pub(crate) fn without_adb() -> Self {
        let harness = Self::new();
        harness.platform.set_path(std::iter::empty());
        harness.toolchain.invalidate();
        harness
    }

    /// A harness whose PATH holds no `frida`, for the "CLI is missing" case.
    pub(crate) fn without_frida() -> Self {
        let harness = Self::new();
        let bin = harness.platform.root().join("bin");
        for name in ["frida", "frida.exe"] {
            let _ = std::fs::remove_file(bin.join(name));
        }
        harness.toolchain.invalidate();
        harness
    }

    /// The scripted executor.
    pub(crate) fn executor(&self) -> &Arc<FakeExecutor> {
        &self.executor
    }

    /// A transport wired to this harness, with every pause removed.
    pub(crate) fn adb(&self) -> Adb {
        Adb::production(
            Arc::clone(&self.toolchain),
            Arc::clone(&self.sink) as Arc<dyn EventSink>,
        )
        .with_executor(Arc::clone(&self.executor) as Arc<dyn CommandExecutor>)
        .with_timing(Timing::instant())
    }

    /// The toolchain the transport resolves through.
    pub(crate) fn toolchain(&self) -> &Arc<Toolchain> {
        &self.toolchain
    }

    /// The isolated platform.
    pub(crate) fn platform(&self) -> &Arc<FakePlatform> {
        &self.platform
    }

    /// The recording sink, for asserting on emitted `app:log` lines.
    pub(crate) fn sink(&self) -> &RecordingEventSink {
        &self.sink
    }

    /// Writes a verified single-ABI server artifact into the toolchain cache.
    ///
    /// Seeding the cache is how a repair test stays offline: `ServerCache::ensure`
    /// re-verifies the stored digest and reuses the artifact, so no download and
    /// no remote digest are needed.
    pub(crate) fn seed_server_artifact(&self, version: &str, abi: Abi) -> PathBuf {
        seed_server_artifact(&self.toolchain.server(), version, abi)
    }
}

/// Writes a verified single-ABI server artifact into `cache`.
///
/// Free-standing so a suite that builds its own `AppState` — the IPC command
/// tests — can seed the same cache the command reads, without borrowing this
/// harness's platform.
pub(crate) fn seed_server_artifact(cache: &ServerCache, version: &str, abi: Abi) -> PathBuf {
    let path = cache
        .path_for(version, abi)
        .expect("the cache reports a path");
    let directory = path.parent().expect("the artifact directory");
    std::fs::create_dir_all(directory).expect("the cache directory is created");

    let binary = format!("frida-server {version} {}\n", abi.as_str());
    std::fs::write(&path, binary.as_bytes()).expect("the artifact is written");

    let digest = sha256_hex(binary.as_bytes());
    let meta = serde_json::json!({
        "version": version,
        "abi": abi.as_str(),
        "sha256": digest,
        "assetSha256": digest,
        "size": binary.len(),
        "source": format!("https://mirror.example/frida/{version}/frida-server-{}-{}.xz", version, abi.as_str()),
        "asset": format!("frida-server-{}-{}.xz", version, abi.as_str()),
        "fetchedAt": "2025-01-01T00:00:00Z",
    });
    std::fs::write(
        directory.join("meta.json"),
        serde_json::to_vec(&meta).expect("the metadata serialises"),
    )
    .expect("the metadata is written");

    path
}

/// Lower-case hex SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);

    hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
