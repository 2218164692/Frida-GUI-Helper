//! Fixtures shared by the toolchain tests.
//!
//! One harness composes the three fakes the module needs — an isolated
//! platform, an offline transport, and a recording event sink — so every test
//! is deterministic and none of them can reach the network or the developer's
//! own `adb`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use crate::core::toolchain::{
    FakeHttpTransport, HttpTransport, ServerCache, Tool, Toolchain, ToolchainConfig,
};
use crate::events::{EventSink, RecordingEventSink};
use crate::platform::fake::{FakePlatform, ProbeResponse};
use crate::platform::Platform;

pub(crate) use super::archive::test_support::{sha256_of, write_zip};

/// What `adb version` prints on a real host.
pub(crate) const ADB_OUTPUT: &str = "Android Debug Bridge version 1.0.41";

/// What `frida --version` prints.
pub(crate) const FRIDA_OUTPUT: &str = "17.16.4";

static ARCHIVE_SEQ: AtomicU64 = AtomicU64::new(0);

/// The fakes one toolchain test runs against.
pub(crate) struct Harness {
    platform: Arc<FakePlatform>,
    http: Arc<FakeHttpTransport>,
    sink: Arc<RecordingEventSink>,
}

impl Harness {
    /// Builds an isolated harness whose fixtures answer with the real version
    /// strings, so a test only registers a probe when it wants one to fail.
    pub(crate) fn new() -> Self {
        let platform = FakePlatform::new();
        for (tool, output) in [
            (Tool::Adb, ADB_OUTPUT),
            (Tool::Frida, FRIDA_OUTPUT),
            (Tool::FridaPs, FRIDA_OUTPUT),
        ] {
            platform.set_probe(tool.name(), ProbeResponse::Ok(output.to_owned()));
        }

        Self {
            platform: Arc::new(platform),
            http: Arc::new(FakeHttpTransport::new()),
            sink: Arc::new(RecordingEventSink::new()),
        }
    }

    /// The isolated platform.
    pub(crate) fn platform(&self) -> &FakePlatform {
        &self.platform
    }

    /// The offline transport.
    pub(crate) fn http(&self) -> &FakeHttpTransport {
        &self.http
    }

    /// The recording event sink.
    pub(crate) fn sink(&self) -> &RecordingEventSink {
        &self.sink
    }

    /// A toolchain with the default configuration.
    pub(crate) fn toolchain(&self) -> Toolchain {
        self.toolchain_with(ToolchainConfig::default())
    }

    /// A toolchain with `config`, wired to this harness.
    pub(crate) fn toolchain_with(&self, config: ToolchainConfig) -> Toolchain {
        let platform: Arc<dyn Platform> = self.platform.clone();
        let transport: Arc<dyn HttpTransport> = self.http.clone();
        let sink: Arc<dyn EventSink> = self.sink.clone();

        Toolchain::new(platform, config)
            .with_transport(transport)
            .with_sink(sink)
    }

    /// A server cache wired to this harness, for `mirror`.
    pub(crate) fn server_cache(&self, mirror: &str) -> ServerCache {
        let platform: Arc<dyn Platform> = self.platform.clone();
        let transport: Arc<dyn HttpTransport> = self.http.clone();
        let sink: Arc<dyn EventSink> = self.sink.clone();

        ServerCache::new(platform, transport, sink, mirror)
    }

    /// Writes an executable fixture and registers the version it reports.
    pub(crate) fn fixture(&self, directory: &str, tool: Tool, output: &str) -> PathBuf {
        self.platform
            .set_probe(tool.name(), ProbeResponse::Ok(output.to_owned()));

        self.platform.write_executable(directory, tool.name())
    }

    /// Writes a ZIP with `entries` and returns its path and digest.
    pub(crate) fn write_archive(&self, entries: &[(&str, &[u8])]) -> (PathBuf, String) {
        let sequence = ARCHIVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = self.platform.root().join(format!("fixture-{sequence}.zip"));
        write_zip(&path, entries);
        let digest = sha256_of(&std::fs::read(&path).expect("the fixture archive is readable"));

        (path, digest)
    }

    /// Writes a ZIP that ships `tool` the way a real archive lays it out, and
    /// returns its path and digest.
    ///
    /// The extracted file's content is irrelevant: the fake answers a version
    /// probe by fixture name, exactly as a real `adb` would answer with its own
    /// version.
    pub(crate) fn tool_archive(&self, tool: Tool) -> (PathBuf, String) {
        let name = self
            .platform
            .candidate_names(tool.name())
            .into_iter()
            .next()
            .expect("every tool has a candidate name");
        let entry = format!("platform-tools/{name}");

        self.write_archive(&[(entry.as_str(), b"fixture binary")])
    }
}
