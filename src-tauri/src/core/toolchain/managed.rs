//! The explicit, opt-in managed toolchain install (docs/ARCHITECTURE.md §5.2).
//!
//! ```text
//! AppCache/toolchain/managed/
//!   <tool>/<version>/meta.json      # tool, version, executable, source, sha256
//!   <tool>/<version>/...            # the extracted archive
//! ```
//!
//! Preparing is never part of a run: the user asks for it, the archive digest is
//! verified before extraction, the archive is unpacked with path-traversal
//! checks, and the install is named after the version the extracted executable
//! actually reports — the resolver can only find a directory whose binding has a
//! live probe behind it.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};
use crate::events::{EventSink, RuntimePhase};
use crate::platform::Platform;

use super::archive::{extract_zip, normalize_sha256, sha256_file, write_atomically};
use super::progress::Job;
use super::transport::HttpTransport;
use super::{probe_version, timestamp_now, Tool, ToolBinding, ToolSource, Version};

/// Digest record written beside every managed install.
pub(crate) const META_FILE: &str = "meta.json";

/// Directory names an extracted archive may keep the executable in.
const NESTED_DIRS: [&str; 4] = ["", "bin", "platform-tools", "tools"];

/// Distinguishes install workspaces created inside one process.
static INSTALL_SEQ: AtomicU64 = AtomicU64::new(0);

/// One explicit managed install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareRequest {
    /// Tool the archive installs.
    pub tool: Tool,
    /// Archive URL.
    pub url: String,
    /// Correlates the `runtime:progress` events of this job.
    pub job_id: String,
    /// Expected SHA-256 of the archive. `None` fails closed.
    pub digest: Option<String>,
    /// Version the caller expects the archive to contain, when it knows one.
    pub expected_version: Option<String>,
}

impl PrepareRequest {
    /// Builds a request for one archive.
    #[must_use]
    pub fn new(tool: Tool, url: impl Into<String>, job_id: impl Into<String>) -> Self {
        Self {
            tool,
            url: url.into(),
            job_id: job_id.into(),
            digest: None,
            expected_version: None,
        }
    }

    /// Supplies the published digest of the archive.
    #[must_use]
    pub fn with_digest(mut self, digest: impl Into<String>) -> Self {
        self.digest = Some(digest.into());
        self
    }

    /// Pins the version the archive must contain.
    #[must_use]
    pub fn with_expected_version(mut self, version: impl Into<String>) -> Self {
        self.expected_version = Some(version.into());
        self
    }
}

/// The result of a successful prepare.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedTool {
    /// The binding the resolver will now return for this tool.
    pub binding: ToolBinding,
    /// Directory the version lives in.
    pub version_dir: PathBuf,
    /// SHA-256 of the archive that was installed.
    pub archive_sha256: String,
}

/// What one managed version directory records about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ManagedMeta {
    pub(crate) tool: String,
    pub(crate) version: String,
    /// Executable path relative to the version directory, `/`-separated.
    pub(crate) executable: String,
    pub(crate) source: String,
    pub(crate) sha256: String,
    pub(crate) installed_at: String,
}

/// The executable an installed version directory records, if it still exists.
///
/// The record is validated like an archive entry: a hand-edited `meta.json` must
/// not be able to point the resolver outside the version directory.
pub(crate) fn installed_executable(version_dir: &Path) -> Option<PathBuf> {
    let raw = fs::read(version_dir.join(META_FILE)).ok()?;
    let meta: ManagedMeta = serde_json::from_slice(&raw).ok()?;
    let relative = slash_relative_path(&meta.executable)?;
    let executable = version_dir.join(relative);

    executable.is_file().then_some(executable)
}

/// Installs one archive into the managed directory.
pub(crate) fn prepare(
    platform: &dyn Platform,
    transport: &dyn HttpTransport,
    sink: &dyn EventSink,
    managed_root: &Path,
    deadline: Duration,
    request: &PrepareRequest,
) -> Result<PreparedTool, AppError> {
    let token = install_token();
    let asset = file_name(&request.url);
    let mut job = Job::new(sink, &request.job_id);
    job.set_asset(&asset);
    if let Some(version) = request.expected_version.as_deref() {
        job.set_version(version);
    }
    job.step(
        RuntimePhase::Resolve,
        format!("preparing {}", request.tool.name()),
    );

    // Both fail-closed checks run before the managed directory is created and
    // before a byte is requested: an unverifiable request must cost nothing.
    if request
        .expected_version
        .as_deref()
        .is_some_and(|version| Version::parse(version).is_none())
    {
        let error = AppError::new(
            ErrorCode::ToolchainVersionMismatch,
            format!(
                "{} is not a usable version to pin",
                request.expected_version.as_deref().unwrap_or_default()
            ),
        )
        .with_recovery(
            RecoveryAction::new(RecoveryKind::OpenSettings).with_target(request.tool.name()),
        );
        job.fail("verifying the expected version", &error);
        return Err(error);
    }

    let expected = match request.digest.as_deref().and_then(normalize_sha256) {
        Some(digest) => digest,
        None => {
            let error = AppError::new(
                ErrorCode::ChecksumMismatch,
                "The toolchain archive has no SHA-256 digest to verify",
            )
            .with_detail("refusing to install an artifact without a published digest");
            job.fail("verifying the archive digest", &error);
            return Err(error);
        }
    };

    fs::create_dir_all(managed_root)?;
    let archive = managed_root.join(format!(".download-{token}.zip"));
    let staging = managed_root.join(format!(".staging-{token}"));
    remove_dir(&staging);

    job.step(RuntimePhase::Download, format!("downloading {asset}"));
    if let Err(error) = download(transport, &request.url, &archive, &job, &asset) {
        remove_file(&archive);
        job.fail("downloading the archive", &error);
        return Err(error);
    }

    job.step(RuntimePhase::Verify, "verifying the archive digest");
    let actual = match sha256_file(&archive) {
        Ok(digest) => digest,
        Err(error) => {
            remove_file(&archive);
            job.fail("verifying the archive digest", &error);
            return Err(error);
        }
    };
    if !actual.eq_ignore_ascii_case(&expected) {
        remove_file(&archive);
        let error = AppError::new(
            ErrorCode::ChecksumMismatch,
            "The downloaded toolchain archive failed SHA-256 verification",
        )
        .with_detail(format!("expected {expected}, got {actual}"));
        job.fail("verifying the archive digest", &error);
        return Err(error);
    }

    job.step(RuntimePhase::Install, "extracting the archive");
    if let Err(error) = extract_zip(&archive, &staging) {
        remove_file(&archive);
        remove_dir(&staging);
        job.fail("extracting the archive", &error);
        return Err(error);
    }
    remove_file(&archive);

    let (relative, probed) = match locate(
        platform,
        &staging,
        request.tool,
        deadline,
        request.expected_version.as_deref(),
    ) {
        Ok(found) => found,
        Err(error) => {
            remove_dir(&staging);
            job.fail("activating the extracted tool", &error);
            return Err(error);
        }
    };

    let version = probed.raw().to_owned();
    let version_dir = managed_root.join(request.tool.name()).join(&version);
    if let Some(parent) = version_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    remove_dir(&version_dir);
    if let Err(error) = fs::rename(&staging, &version_dir) {
        remove_dir(&staging);
        let error = AppError::from(error);
        job.fail("activating the extracted tool", &error);
        return Err(error);
    }

    // Activation happens only after the installed path itself answers a probe:
    // a directory that cannot be resolved is not an install. The execute bit was
    // applied inside the staging directory and survives the rename.
    let installed = version_dir.join(&relative);
    let binding = match probe_version(platform, &installed, request.tool, deadline) {
        Ok(version) => ToolBinding {
            tool: request.tool,
            path: installed,
            version,
            source: ToolSource::Managed,
        },
        Err(failure) => {
            let error = AppError::new(
                ErrorCode::ToolchainProbeFailed,
                format!(
                    "The installed {} does not answer a version probe",
                    request.tool.name()
                ),
            )
            .with_detail(failure.describe())
            .with_recovery(
                RecoveryAction::new(RecoveryKind::OpenSettings).with_target(request.tool.name()),
            );
            remove_dir(&version_dir);
            job.fail("activating the extracted tool", &error);
            return Err(error);
        }
    };

    let meta = ManagedMeta {
        tool: request.tool.name().to_owned(),
        version: version.clone(),
        executable: relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("/"),
        source: request.url.clone(),
        sha256: actual.clone(),
        installed_at: timestamp_now(),
    };
    write_meta(&version_dir.join(META_FILE), &meta)?;

    job.step(
        RuntimePhase::Done,
        format!("{} {} is ready", request.tool.name(), version),
    );

    Ok(PreparedTool {
        binding,
        version_dir,
        archive_sha256: actual,
    })
}

/// Finds the executable inside a freshly extracted archive and probes it.
fn locate(
    platform: &dyn Platform,
    staging: &Path,
    tool: Tool,
    deadline: Duration,
    expected_version: Option<&str>,
) -> Result<(PathBuf, Version), AppError> {
    let mut searched: Vec<PathBuf> = NESTED_DIRS
        .iter()
        .map(|nested| {
            if nested.is_empty() {
                staging.to_path_buf()
            } else {
                staging.join(nested)
            }
        })
        .collect();
    searched.retain(|directory| directory.is_dir());

    // The extracted files are not executable yet, so the search matches names
    // and the mode is applied to the hit before it is probed.
    let names = platform.candidate_names(tool.name());
    let Some(executable) = searched
        .iter()
        .flat_map(|directory| names.iter().map(move |name| directory.join(name)))
        .find(|path| path.is_file())
    else {
        return Err(AppError::new(
            ErrorCode::ToolchainProbeFailed,
            format!("The archive does not contain {}", tool.name()),
        )
        .with_detail(format!(
            "searched {}",
            searched
                .iter()
                .map(|directory| directory.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    };

    platform.make_executable(&executable)?;
    let version = probe_version(platform, &executable, tool, deadline).map_err(|failure| {
        AppError::new(
            ErrorCode::ToolchainProbeFailed,
            format!(
                "The extracted {} does not answer a version probe",
                tool.name()
            ),
        )
        .with_detail(failure.describe())
        .with_recovery(RecoveryAction::new(RecoveryKind::OpenSettings).with_target(tool.name()))
    })?;

    if let Some(expected) = expected_version.and_then(Version::parse) {
        if expected != version {
            return Err(AppError::new(
                ErrorCode::ToolchainVersionMismatch,
                format!(
                    "The archive contains {} {}, not {}",
                    tool.name(),
                    version,
                    expected
                ),
            )
            .with_detail(format!(
                "expected version {expected}, extracted version {version}"
            ))
            .with_recovery(
                RecoveryAction::new(RecoveryKind::OpenSettings).with_target(tool.name()),
            ));
        }
    }

    let relative = executable
        .strip_prefix(staging)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| {
            executable
                .file_name()
                .map(PathBuf::from)
                .unwrap_or_default()
        });

    Ok((relative, version))
}

fn download(
    transport: &dyn HttpTransport,
    url: &str,
    path: &Path,
    job: &Job<'_>,
    asset: &str,
) -> Result<(), AppError> {
    let mut sink = BufWriter::new(File::create(path)?);
    let stage = format!("downloading {asset}");

    let result = transport.download(url, &mut sink, &mut |downloaded, total| {
        job.bytes(&stage, downloaded, total);
    });

    result.and_then(|()| sink.flush().map_err(AppError::from))
}

fn write_meta(path: &Path, meta: &ManagedMeta) -> Result<(), AppError> {
    let encoded = serde_json::to_vec_pretty(meta).map_err(|error| {
        AppError::internal("The install metadata could not be encoded")
            .with_detail(error.to_string())
    })?;

    write_atomically(path, &encoded)
}

/// Reads a `/`-separated relative path back, refusing anything that escapes.
fn slash_relative_path(raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.starts_with('/') {
        return None;
    }

    let mut relative = PathBuf::new();
    for component in raw.split('/') {
        match component {
            "" | "." => continue,
            ".." => return None,
            component if component.contains('\\') || component.contains(':') => return None,
            component => relative.push(component),
        }
    }

    (!relative.as_os_str().is_empty()).then_some(relative)
}

/// The last path segment of a URL, for progress labels only.
fn file_name(url: &str) -> String {
    url.rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("archive.zip")
        .to_owned()
}

fn install_token() -> String {
    let sequence = INSTALL_SEQ.fetch_add(1, Ordering::Relaxed);

    format!("{}-{sequence}", std::process::id())
}

fn remove_file(path: &Path) {
    let _ = fs::remove_file(path);
}

fn remove_dir(path: &Path) {
    let _ = fs::remove_dir_all(path);
}
