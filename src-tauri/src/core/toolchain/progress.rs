//! `runtime:progress` reporting shared by every toolchain job
//! (docs/ARCHITECTURE.md §6.4).
//!
//! One [`Job`] carries the `jobId` that correlates a download's events and the
//! fields — version, asset, ABI — that only the caller knows. Phases and stages
//! stay here so a server download, a managed install, and a cache hit all report
//! the same vocabulary.

use crate::error::AppError;
use crate::events::{EventPayload, EventSink, RuntimePhase, RuntimeProgress};

/// One download/verify/install job.
pub(crate) struct Job<'a> {
    sink: &'a dyn EventSink,
    job_id: &'a str,
    version: Option<String>,
    asset: Option<String>,
    abi: Option<String>,
}

impl<'a> Job<'a> {
    /// Starts a job that reports through `sink` under `job_id`.
    pub(crate) fn new(sink: &'a dyn EventSink, job_id: &'a str) -> Self {
        Self {
            sink,
            job_id,
            version: None,
            asset: None,
            abi: None,
        }
    }

    /// Names the tool or artifact version this job installs.
    pub(crate) fn set_version(&mut self, version: impl Into<String>) {
        let version = version.into();

        self.version = Some(version).filter(|value| !value.is_empty());
    }

    /// Names the artifact file or tool being installed.
    pub(crate) fn set_asset(&mut self, asset: impl Into<String>) {
        self.asset = Some(asset.into());
    }

    /// Names the device ABI the artifact targets.
    pub(crate) fn set_abi(&mut self, abi: impl Into<String>) {
        self.abi = Some(abi.into());
    }

    /// Reports a phase that moves no bytes.
    pub(crate) fn step(&self, phase: RuntimePhase, stage: impl Into<String>) {
        self.emit(phase, stage.into(), 0, None, None);
    }

    /// Reports a phase with an explanatory line.
    pub(crate) fn note(&self, phase: RuntimePhase, stage: impl Into<String>, message: &str) {
        self.emit(phase, stage.into(), 0, None, Some(message.to_owned()));
    }

    /// Reports transferred bytes for the download phase.
    pub(crate) fn bytes(&self, stage: &str, downloaded: u64, total: Option<u64>) {
        self.emit(
            RuntimePhase::Download,
            stage.to_owned(),
            downloaded,
            total,
            None,
        );
    }

    /// Reports the failure that ends this job.
    pub(crate) fn fail(&self, stage: &str, error: &AppError) {
        self.emit(
            RuntimePhase::Failed,
            stage.to_owned(),
            0,
            None,
            Some(error.message.clone()),
        );
    }

    fn emit(
        &self,
        phase: RuntimePhase,
        stage: String,
        downloaded: u64,
        total: Option<u64>,
        message: Option<String>,
    ) {
        let mut progress = RuntimeProgress::new(self.job_id, phase, stage);

        progress.version.clone_from(&self.version);
        progress.asset.clone_from(&self.asset);
        progress.abi.clone_from(&self.abi);
        match total {
            Some(total) => progress = progress.with_progress(downloaded, total),
            None => progress.downloaded_bytes = downloaded,
        }
        if let Some(message) = message {
            progress = progress.with_message(message);
        }

        progress.emit(self.sink);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EventName, RecordingEventSink};
    use serde_json::json;

    #[test]
    fn a_job_stamps_every_event_with_its_correlation_fields() {
        let sink = RecordingEventSink::new();
        let mut job = Job::new(&sink, "job-7");

        job.set_version("17.16.4");
        job.set_asset("frida-server-17.16.4-android-arm64.xz");
        job.set_abi("android-arm64");
        job.bytes("downloading android-arm64", 512, Some(2048));

        let event = sink.last().expect("one progress event");
        assert_eq!(event.name(), EventName::RuntimeProgress);
        assert_eq!(event.body()["jobId"], json!("job-7"));
        assert_eq!(event.body()["abi"], json!("android-arm64"));
        assert_eq!(event.body()["downloadedBytes"], json!(512));
        assert_eq!(event.body()["percent"], json!(25.0));
    }

    #[test]
    fn an_empty_version_is_reported_as_unknown() {
        let sink = RecordingEventSink::new();
        let mut job = Job::new(&sink, "job");

        job.set_version("");
        job.step(RuntimePhase::Resolve, "resolving");

        let body = sink.last().expect("one event").into_body();
        assert!(body.get("version").is_none(), "{body}");
    }
}
