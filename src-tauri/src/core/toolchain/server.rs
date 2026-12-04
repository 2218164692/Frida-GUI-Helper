//! The on-demand single-ABI `frida-server` cache (docs/ARCHITECTURE.md §5.3).
//!
//! Layout, exactly one executable per version and ABI:
//!
//! ```text
//! AppCache/toolchain/server/
//!   <frida-version>/<abi>/frida-server
//!   <frida-version>/<abi>/meta.json
//! ```
//!
//! Order of operations, and the invariant behind each one:
//!
//! 1. The device ABI is normalised, never guessed: an unknown ABI is
//!    [`ErrorCode::AbiUnsupported`] and downloads nothing.
//! 2. A cache hit re-verifies the stored digest before it is returned, so a
//!    truncated or tampered file is re-fetched instead of pushed to a device.
//! 3. Only the requested ABI is fetched, into a temp file inside the cache.
//! 4. The digest is checked before anything is decompressed or installed, and a
//!    missing digest is treated as a failure: no digest means no install.
//! 5. The `.xz` is expanded into a temp file that is renamed into place, and
//!    `meta.json` records what was verified.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::{AppError, ErrorCode, RecoveryAction, RecoveryKind};
use crate::events::{EventSink, RuntimePhase};
use crate::platform::Platform;

use super::archive::{normalize_sha256, sha256_file, write_atomically, xz_decompress};
use super::progress::Job;
use super::transport::HttpTransport;
use super::{DEFAULT_MIRROR_BASE_URL, SERVER_DIR, TOOLCHAIN_DIR};

/// Name of the installed executable inside one version/ABI directory.
const INSTALLED_FILE: &str = "frida-server";

/// Name of the digest record beside it.
const META_FILE: &str = "meta.json";

/// Distinguishes temp files created inside one process.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// The four Android ABIs Frida publishes a server for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Abi {
    /// `arm64-v8a` on the device, `android-arm64` in the Frida release.
    Arm64,
    /// `armeabi-v7a` on the device, `android-arm` in the Frida release.
    Arm,
    /// `x86` on the device, `android-x86` in the Frida release.
    X86,
    /// `x86_64` on the device, `android-x86_64` in the Frida release.
    X86_64,
}

impl Abi {
    /// Every supported ABI.
    pub const ALL: [Self; 4] = [Self::Arm64, Self::Arm, Self::X86, Self::X86_64];

    /// Normalises a device `ro.product.cpu.abi` value onto a release ABI.
    ///
    /// Both the device spelling and the already-normalised release spelling are
    /// accepted, because preflight reads the former and a stored setting may
    /// carry the latter. Anything else is refused: there is no best guess.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::AbiUnsupported`] for an ABI Frida does not publish.
    pub fn normalize(device_abi: &str) -> Result<Self, AppError> {
        let value = device_abi.trim().to_ascii_lowercase();
        let abi = match value.as_str() {
            "arm64-v8a" | "arm64" | "android-arm64" => Self::Arm64,
            "armeabi-v7a" | "armeabi" | "arm" | "android-arm" => Self::Arm,
            "x86" | "android-x86" => Self::X86,
            "x86_64" | "x86-64" | "android-x86_64" => Self::X86_64,
            _ => return Err(unsupported_abi(device_abi)),
        };

        Ok(abi)
    }

    /// The release label, e.g. `android-arm64`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arm64 => "android-arm64",
            Self::Arm => "android-arm",
            Self::X86 => "android-x86",
            Self::X86_64 => "android-x86_64",
        }
    }

    /// Reads the release label back, for cache-directory lookups.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|abi| abi.as_str() == name.trim().to_ascii_lowercase())
    }
}

/// One fetch of one ABI of one Frida version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerRequest {
    /// Desktop Frida version; the server must match it exactly.
    pub version: String,
    /// The device ABI, as `getprop ro.product.cpu.abi` reports it.
    pub device_abi: String,
    /// Correlates the `runtime:progress` events of this job.
    pub job_id: String,
    /// Expected SHA-256 of the `.xz` asset. `None` fails closed.
    pub digest: Option<String>,
    /// Explicit asset URL; `None` derives it from the mirror base URL.
    pub url: Option<String>,
}

impl ServerRequest {
    /// Builds a request for `version` and the device ABI read from the device.
    #[must_use]
    pub fn new(
        version: impl Into<String>,
        device_abi: impl Into<String>,
        job_id: impl Into<String>,
    ) -> Self {
        Self {
            version: version.into(),
            device_abi: device_abi.into(),
            job_id: job_id.into(),
            digest: None,
            url: None,
        }
    }

    /// Supplies the published digest of the `.xz` asset.
    #[must_use]
    pub fn with_digest(mut self, digest: impl Into<String>) -> Self {
        self.digest = Some(digest.into());
        self
    }

    /// Overrides the derived asset URL.
    #[must_use]
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }
}

/// A verified, installed server artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerArtifact {
    /// Absolute path of the executable to push to the device.
    pub path: PathBuf,
    /// Frida version the artifact belongs to.
    pub version: String,
    /// Normalised release ABI, e.g. `android-arm64`.
    pub abi: String,
    /// SHA-256 of the installed executable.
    pub sha256: String,
    /// Installed size in bytes.
    pub size: u64,
    /// URL the artifact came from, or the one its cache entry recorded.
    pub source: String,
    /// Whether this call reused a verified cache entry.
    pub from_cache: bool,
}

/// What one cache directory remembers about its artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerMeta {
    version: String,
    abi: String,
    /// Digest of the installed executable, re-checked on every cache hit.
    sha256: String,
    /// Digest of the downloaded `.xz` asset.
    asset_sha256: String,
    size: u64,
    source: String,
    asset: String,
    fetched_at: String,
}

/// The single-ABI artifact cache.
pub struct ServerCache {
    platform: Arc<dyn Platform>,
    transport: Arc<dyn HttpTransport>,
    sink: Arc<dyn EventSink>,
    mirror_base_url: String,
}

impl ServerCache {
    /// Builds a cache rooted in the platform's cache directory.
    #[must_use]
    pub fn new(
        platform: Arc<dyn Platform>,
        transport: Arc<dyn HttpTransport>,
        sink: Arc<dyn EventSink>,
        mirror_base_url: impl Into<String>,
    ) -> Self {
        let mirror_base_url = mirror_base_url.into();
        let mirror_base_url = match mirror_base_url.trim() {
            "" => DEFAULT_MIRROR_BASE_URL.to_owned(),
            configured => configured.to_owned(),
        };

        Self {
            platform,
            transport,
            sink,
            mirror_base_url,
        }
    }

    /// The directory this cache lives in.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the platform reports no cache directory.
    pub fn root(&self) -> Result<PathBuf, AppError> {
        Ok(self
            .platform
            .cache_dir()?
            .join(TOOLCHAIN_DIR)
            .join(SERVER_DIR))
    }

    /// The executable path for `version` and `abi`, installed or not.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the platform reports no cache directory,
    /// [`ErrorCode::ToolchainProbeFailed`] for a version string that cannot be
    /// part of a path.
    pub fn path_for(&self, version: &str, abi: Abi) -> Result<PathBuf, AppError> {
        let version = usable_version(version)?;

        Ok(self
            .root()?
            .join(version)
            .join(abi.as_str())
            .join(INSTALLED_FILE))
    }

    /// The release asset name for `version` and `abi`.
    #[must_use]
    pub fn asset_name(&self, version: &str, abi: Abi) -> String {
        format!("frida-server-{}-{}.xz", version.trim(), abi.as_str())
    }

    /// The download URL derived from the configured mirror.
    ///
    /// GitHub's release redirect layout nests assets under `download/`; any
    /// other mirror is treated as a directory that holds `<version>/<asset>`.
    #[must_use]
    pub fn asset_url(&self, version: &str, abi: Abi) -> String {
        let base = self.mirror_base_url.trim_end_matches('/');
        let asset = self.asset_name(version, abi);

        if base.ends_with("/releases") {
            format!("{base}/download/{}/{asset}", version.trim())
        } else {
            format!("{base}/{}/{asset}", version.trim())
        }
    }

    /// Queries the official GitHub Releases API for a published SHA-256 digest
    /// of `(version, abi)` when using the default GitHub releases mirror.
    ///
    /// Returns `None` for custom mirrors, offline hosts, or older Frida
    /// releases that predate GitHub's release asset digest field — callers
    /// still fail closed in [`Self::ensure`] when no digest is available.
    #[must_use]
    pub fn lookup_github_release_digest(&self, version: &str, abi: Abi) -> Option<String> {
        let version = usable_version(version).ok()?;
        let base = self.mirror_base_url.trim_end_matches('/');
        if !base.eq_ignore_ascii_case(DEFAULT_MIRROR_BASE_URL) {
            return None;
        }

        let api_url = format!("https://api.github.com/repos/frida/frida/releases/tags/{version}");
        let mut sink = BoundedVec::new(2 * 1024 * 1024);
        self.transport
            .download(&api_url, &mut sink, &mut |_, _| {})
            .ok()?;

        let release: GitHubRelease = serde_json::from_slice(&sink.bytes).ok()?;
        let target_name = self.asset_name(&version, abi);
        let raw_digest = release
            .assets
            .into_iter()
            .find(|asset| asset.name == target_name)
            .and_then(|asset| asset.digest)?;

        let hex = raw_digest
            .trim()
            .strip_prefix("sha256:")
            .or_else(|| raw_digest.trim().strip_prefix("SHA256:"))
            .unwrap_or(raw_digest.trim());

        normalize_sha256(hex)
    }

    /// Returns the artifact for `request`, downloading only when it is missing
    /// or no longer verifies.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::AbiUnsupported`] for an unknown device ABI,
    /// [`ErrorCode::ToolchainMissing`] when no desktop Frida version is known,
    /// [`ErrorCode::ChecksumMismatch`] when the digest is missing or wrong,
    /// [`ErrorCode::DownloadFailed`] when the transfer or the decompression
    /// fails, and [`ErrorCode::StorageIo`] for a filesystem failure.
    pub fn ensure(&self, request: &ServerRequest) -> Result<ServerArtifact, AppError> {
        let mut job = Job::new(self.sink.as_ref(), &request.job_id);
        job.step(RuntimePhase::Resolve, "normalising the device ABI");

        let abi = match Abi::normalize(&request.device_abi) {
            Ok(abi) => abi,
            Err(error) => {
                job.fail("normalising the device ABI", &error);
                return Err(error);
            }
        };
        job.set_abi(abi.as_str());

        let version = match usable_version(&request.version) {
            Ok(version) => version,
            Err(error) => {
                job.fail("resolving the Frida version", &error);
                return Err(error);
            }
        };
        job.set_version(version.clone());

        let destination = self.path_for(&version, abi)?;
        let directory = destination
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| destination.clone());

        if let Some(artifact) = self.cached(&destination, &directory, &version, abi, &job) {
            job.step(RuntimePhase::Done, "reusing the verified server artifact");
            return Ok(artifact);
        }

        // The digest is checked before the cache directory exists and before a
        // byte is requested: an unverifiable request must not cost a transfer or
        // leave a directory behind. A cache hit above needs no remote digest
        // because it is verified against the one recorded beside it, which is
        // what keeps a prepared host working with no network at all.
        let expected = match expected_digest(request.digest.as_deref()) {
            Ok(expected) => expected,
            Err(error) => {
                job.fail("verifying the asset digest", &error);
                return Err(error);
            }
        };

        fs::create_dir_all(&directory)?;

        let asset = self.asset_name(&version, abi);
        job.set_asset(&asset);
        let url = request
            .url
            .clone()
            .unwrap_or_else(|| self.asset_url(&version, abi));
        job.step(RuntimePhase::Download, format!("downloading {asset}"));

        let download = directory.join(temp_name("xz"));
        if let Err(error) = self.download(&url, &download, &job, &asset) {
            remove_file(&download);
            job.fail("downloading the server artifact", &error);
            return Err(error);
        }

        job.step(RuntimePhase::Verify, "verifying the asset digest");
        let asset_sha256 = match sha256_file(&download) {
            Ok(digest) => digest,
            Err(error) => {
                remove_file(&download);
                job.fail("verifying the asset digest", &error);
                return Err(error);
            }
        };
        if !asset_sha256.eq_ignore_ascii_case(&expected) {
            remove_file(&download);
            let error = AppError::new(
                ErrorCode::ChecksumMismatch,
                "The downloaded server artifact failed SHA-256 verification",
            )
            .with_detail(format!("expected {expected}, got {asset_sha256}"));
            job.fail("verifying the asset digest", &error);
            return Err(error);
        }

        job.step(RuntimePhase::Install, "decompressing the artifact");
        let staged = directory.join(temp_name("bin"));
        let size = match xz_decompress(&download, &staged) {
            Ok(size) => size,
            Err(error) => {
                remove_file(&download);
                remove_file(&staged);
                job.fail("decompressing the artifact", &error);
                return Err(error);
            }
        };
        remove_file(&download);

        let sha256 = match sha256_file(&staged) {
            Ok(digest) => digest,
            Err(error) => {
                remove_file(&staged);
                job.fail("verifying the installed artifact", &error);
                return Err(error);
            }
        };

        // The verified artifact replaces whatever the directory held, and a
        // refused rename leaves no staged file behind.
        remove_file(&destination);
        if let Err(error) = fs::rename(&staged, &destination) {
            remove_file(&staged);
            let error = AppError::from(error);
            job.fail("installing the server artifact", &error);
            return Err(error);
        }
        self.platform.set_private_file_permissions(&destination)?;

        let meta = ServerMeta {
            version: version.clone(),
            abi: abi.as_str().to_owned(),
            sha256: sha256.clone(),
            asset_sha256,
            size,
            source: url,
            asset,
            fetched_at: super::timestamp_now(),
        };
        write_meta(&directory.join(META_FILE), &meta)?;

        job.step(RuntimePhase::Done, "server artifact ready");

        Ok(ServerArtifact {
            path: destination,
            version,
            abi: abi.as_str().to_owned(),
            sha256,
            size,
            source: meta.source,
            from_cache: false,
        })
    }

    /// Re-verifies an existing cache entry, dropping it when it no longer
    /// matches its recorded digest.
    fn cached(
        &self,
        destination: &Path,
        directory: &Path,
        version: &str,
        abi: Abi,
        job: &Job<'_>,
    ) -> Option<ServerArtifact> {
        if !destination.is_file() {
            return None;
        }
        let raw = fs::read(directory.join(META_FILE)).ok()?;
        let meta: ServerMeta = serde_json::from_slice(&raw).ok()?;
        if meta.version != version || meta.abi != abi.as_str() {
            return None;
        }

        job.step(RuntimePhase::Verify, "verifying the cached artifact");
        match sha256_file(destination) {
            Ok(actual) if actual.eq_ignore_ascii_case(&meta.sha256) => Some(ServerArtifact {
                path: destination.to_path_buf(),
                version: meta.version,
                abi: meta.abi,
                sha256: meta.sha256,
                size: meta.size,
                source: meta.source,
                from_cache: true,
            }),
            _ => {
                // Tampered, truncated, or unreadable: never hand it to a device.
                remove_file(destination);
                remove_file(&directory.join(META_FILE));
                job.note(
                    RuntimePhase::Verify,
                    "the cached artifact failed verification",
                    "fetching a verified copy",
                );
                None
            }
        }
    }

    fn download(&self, url: &str, path: &Path, job: &Job<'_>, asset: &str) -> Result<(), AppError> {
        let mut sink = BufWriter::new(File::create(path)?);
        let stage = format!("downloading {asset}");

        let result = self
            .transport
            .download(url, &mut sink, &mut |downloaded, total| {
                job.bytes(&stage, downloaded, total);
            });

        result.and_then(|()| sink.flush().map_err(AppError::from))
    }
}

impl std::fmt::Debug for ServerCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerCache")
            .field("mirror_base_url", &self.mirror_base_url)
            .finish_non_exhaustive()
    }
}

/// A digest the caller supplied, or the fail-closed error.
fn expected_digest(digest: Option<&str>) -> Result<String, AppError> {
    digest.and_then(normalize_sha256).ok_or_else(|| {
        AppError::new(
            ErrorCode::ChecksumMismatch,
            "The server artifact has no SHA-256 digest to verify",
        )
        .with_detail(
            "refusing to install an artifact without a published SHA-256 digest; \
             supply the digest in Settings -> Server cache or place a matching frida-server on the device",
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::OpenSettings).with_target("server"))
    })
}

/// Subset of the GitHub Releases API payload needed to read asset digests.
#[derive(Debug, Deserialize)]
struct GitHubRelease {
    #[serde(default)]
    assets: Vec<GitHubReleaseAsset>,
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseAsset {
    name: String,
    #[serde(default)]
    digest: Option<String>,
}

/// Bounded in-memory sink so a metadata response cannot grow without limit.
struct BoundedVec {
    bytes: Vec<u8>,
    limit: usize,
}

impl BoundedVec {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }
}

impl Write for BoundedVec {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().saturating_add(buf.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "release metadata exceeded size limit",
            ));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A version string that is safe to use as a path component.
fn usable_version(raw: &str) -> Result<String, AppError> {
    let version = raw.trim();

    if version.is_empty() {
        return Err(AppError::new(
            ErrorCode::ToolchainMissing,
            "The desktop Frida version is required to fetch a server artifact",
        )
        .with_recovery(RecoveryAction::new(RecoveryKind::OpenSettings).with_target("frida")));
    }

    let usable = version
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_'))
        && !version.contains("..")
        && !version.starts_with('.');

    if !usable {
        return Err(AppError::new(
            ErrorCode::ToolchainProbeFailed,
            "The desktop Frida version is not a usable version string",
        )
        .with_detail(format!("refusing the version {version:?} as a cache path")));
    }

    Ok(version.to_owned())
}

fn unsupported_abi(device_abi: &str) -> AppError {
    AppError::new(
        ErrorCode::AbiUnsupported,
        format!("This device ABI is not supported: {}", device_abi.trim()),
    )
    .with_detail(
        "frida-server is published for android-arm64, android-arm, android-x86, and android-x86_64",
    )
    .with_recovery(RecoveryAction::new(RecoveryKind::RunPreflight).with_target("abi"))
}

fn temp_name(extension: &str) -> String {
    let sequence = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);

    format!(
        ".frida-server-{}-{sequence}.{extension}",
        std::process::id()
    )
}

fn remove_file(path: &Path) {
    let _ = fs::remove_file(path);
}

fn write_meta(path: &Path, meta: &ServerMeta) -> Result<(), AppError> {
    let encoded = serde_json::to_vec_pretty(meta).map_err(|error| {
        AppError::internal("The artifact metadata could not be encoded")
            .with_detail(error.to_string())
    })?;

    write_atomically(path, &encoded)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::core::toolchain::archive::test_support::{sha256_of, xz_bytes};
    use crate::core::toolchain::test_support::Harness;
    use crate::events::EventName;

    const VERSION: &str = "17.16.4";
    const PAYLOAD: &[u8] = b"frida-server android payload";

    fn served(harness: &Harness, cache: &ServerCache, abi: Abi) -> (String, String) {
        let compressed = xz_bytes(PAYLOAD);
        let url = cache.asset_url(VERSION, abi);
        harness.http().serve(&url, compressed.clone());

        (url, sha256_of(&compressed))
    }

    /// Files in one version/ABI directory, so a test can prove that a failed
    /// install left no temp file behind.
    fn strays(cache: &ServerCache, abi: Abi) -> Vec<String> {
        let path = cache.path_for(VERSION, abi).expect("a cache path");
        let directory = path.parent().expect("the abi directory");

        match fs::read_dir(directory) {
            Ok(entries) => entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    #[test]
    fn abi_normalisation_maps_the_four_device_names() {
        for (device, release) in [
            ("arm64-v8a", Abi::Arm64),
            ("armeabi-v7a", Abi::Arm),
            ("x86", Abi::X86),
            ("x86_64", Abi::X86_64),
        ] {
            assert_eq!(Abi::normalize(device).expect("a supported ABI"), release);
            assert_eq!(Abi::from_name(release.as_str()), Some(release));
            assert_eq!(Abi::normalize(release.as_str()), Ok(release));
        }

        let names: BTreeSet<&str> = Abi::ALL.iter().map(|abi| abi.as_str()).collect();
        assert_eq!(
            names.into_iter().collect::<Vec<_>>(),
            [
                "android-arm",
                "android-arm64",
                "android-x86",
                "android-x86_64"
            ]
        );
    }

    #[test]
    fn an_unknown_abi_fails_before_any_download() {
        let harness = Harness::new();
        let cache = harness.server_cache(DEFAULT_MIRROR_BASE_URL);

        let error = cache
            .ensure(&ServerRequest::new(VERSION, "mips64", "job-abi"))
            .expect_err("there is no best guess");

        assert_eq!(error.code, ErrorCode::AbiUnsupported);
        assert_eq!(
            error.recovery.as_ref().map(|action| action.kind),
            Some(RecoveryKind::RunPreflight)
        );
        assert_eq!(harness.http().call_count(), 0);
        assert!(!cache
            .path_for(VERSION, Abi::Arm64)
            .expect("a cache path")
            .exists());
        assert!(harness
            .sink()
            .events()
            .iter()
            .any(|event| event.body()["phase"] == "failed"));
    }

    #[test]
    fn a_miss_downloads_one_abi_decompresses_and_records_meta() {
        let harness = Harness::new();
        let cache = harness.server_cache(DEFAULT_MIRROR_BASE_URL);
        let (url, asset_digest) = served(&harness, &cache, Abi::Arm64);
        let request = ServerRequest::new(VERSION, "arm64-v8a", "job-download")
            .with_digest(asset_digest.clone());

        let artifact = cache.ensure(&request).expect("the artifact installs");

        assert!(!artifact.from_cache);
        assert_eq!(artifact.version, VERSION);
        assert_eq!(artifact.abi, "android-arm64");
        assert_eq!(artifact.sha256, sha256_of(PAYLOAD));
        assert_eq!(artifact.size, PAYLOAD.len() as u64);
        assert_eq!(artifact.source, url);
        assert_eq!(
            fs::read(&artifact.path).expect("the binary is readable"),
            PAYLOAD
        );
        assert_eq!(harness.http().calls(), [url]);

        let meta_path = artifact
            .path
            .parent()
            .expect("the abi directory")
            .join(META_FILE);
        let meta: serde_json::Value =
            serde_json::from_slice(&fs::read(meta_path).expect("meta.json is written"))
                .expect("meta.json is JSON");
        assert_eq!(meta["version"], VERSION);
        assert_eq!(meta["abi"], "android-arm64");
        assert_eq!(meta["sha256"], sha256_of(PAYLOAD));
        assert_eq!(meta["assetSha256"], asset_digest);
        assert_eq!(meta["size"], PAYLOAD.len() as u64);
        assert!(meta["fetchedAt"].is_string());

        // Exactly the requested ABI was fetched.
        let version_directory = artifact
            .path
            .parent()
            .and_then(Path::parent)
            .expect("the version directory");
        let abis: Vec<String> = fs::read_dir(version_directory)
            .expect("the version directory is readable")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(abis, ["android-arm64"]);
        assert_eq!(harness.http().call_count(), 1);

        // The second call reuses the verified entry instead of downloading.
        let cached = cache.ensure(&request).expect("the cache hit works");
        assert!(cached.from_cache);
        assert_eq!(cached.sha256, artifact.sha256);
        assert_eq!(harness.http().call_count(), 1);
    }

    #[test]
    fn a_tampered_cache_entry_is_reverified_and_refetched() {
        let harness = Harness::new();
        let cache = harness.server_cache(DEFAULT_MIRROR_BASE_URL);
        let (_, asset_digest) = served(&harness, &cache, Abi::Arm64);
        let request =
            ServerRequest::new(VERSION, "arm64-v8a", "job-tamper").with_digest(asset_digest);

        let original = cache.ensure(&request).expect("the artifact installs");
        fs::write(&original.path, b"a different binary").expect("the cache entry is tampered with");

        let refetched = cache
            .ensure(&request)
            .expect("the tampered entry is replaced");

        assert!(!refetched.from_cache);
        assert_eq!(
            fs::read(&refetched.path).expect("the binary is readable"),
            PAYLOAD
        );
        assert_eq!(harness.http().call_count(), 2);
        assert_eq!(strays(&cache, Abi::Arm64), ["frida-server", META_FILE]);
    }

    #[test]
    fn a_missing_digest_fails_closed_and_installs_nothing() {
        let harness = Harness::new();
        let cache = harness.server_cache(DEFAULT_MIRROR_BASE_URL);
        served(&harness, &cache, Abi::Arm64);

        let error = cache
            .ensure(&ServerRequest::new(VERSION, "arm64-v8a", "job-no-digest"))
            .expect_err("no digest means no install");

        assert_eq!(error.code, ErrorCode::ChecksumMismatch);
        assert_eq!(
            harness.http().call_count(),
            0,
            "a missing digest must be refused before any transfer"
        );
        assert!(!cache
            .path_for(VERSION, Abi::Arm64)
            .expect("a cache path")
            .exists());
        assert!(
            strays(&cache, Abi::Arm64).is_empty(),
            "{:?}",
            strays(&cache, Abi::Arm64)
        );
        assert!(harness
            .sink()
            .events()
            .iter()
            .any(|event| event.body()["phase"] == "failed"));
    }

    #[test]
    fn a_digest_mismatch_deletes_the_downloaded_temp_file() {
        let harness = Harness::new();
        let cache = harness.server_cache(DEFAULT_MIRROR_BASE_URL);
        served(&harness, &cache, Abi::Arm64);
        let wrong = sha256_of(b"some other build");

        let error = cache
            .ensure(&ServerRequest::new(VERSION, "arm64-v8a", "job-mismatch").with_digest(wrong))
            .expect_err("a wrong digest refuses the install");

        assert_eq!(error.code, ErrorCode::ChecksumMismatch);
        assert_eq!(
            error.recovery.map(|action| action.kind),
            Some(RecoveryKind::Retry)
        );
        assert!(
            strays(&cache, Abi::Arm64).is_empty(),
            "the download must be deleted: {:?}",
            strays(&cache, Abi::Arm64)
        );
        assert_eq!(
            harness.http().call_count(),
            1,
            "a checksum mismatch is not retried automatically"
        );
    }

    #[test]
    fn a_version_that_cannot_be_a_path_component_is_refused() {
        let harness = Harness::new();
        let cache = harness.server_cache(DEFAULT_MIRROR_BASE_URL);

        for version in ["", "  ", "..", "../escape", "17.16.4/../../etc"] {
            let error = cache
                .ensure(&ServerRequest::new(version, "arm64-v8a", "job-version"))
                .expect_err("an unusable version is refused");

            assert!(
                matches!(
                    error.code,
                    ErrorCode::ToolchainMissing | ErrorCode::ToolchainProbeFailed
                ),
                "{version:?} produced {:?}",
                error.code
            );
        }

        assert_eq!(harness.http().call_count(), 0);
    }

    #[test]
    fn progress_events_report_the_job_abi_bytes_and_percent() {
        let harness = Harness::new();
        let cache = harness.server_cache(DEFAULT_MIRROR_BASE_URL);
        let (_, asset_digest) = served(&harness, &cache, Abi::Arm64);

        cache
            .ensure(
                &ServerRequest::new(VERSION, "arm64-v8a", "job-progress").with_digest(asset_digest),
            )
            .expect("the artifact installs");

        let events = harness.sink().events();
        assert!(!events.is_empty());
        assert!(events
            .iter()
            .all(|event| event.name() == EventName::RuntimeProgress));
        assert!(events
            .iter()
            .all(|event| event.body()["jobId"] == "job-progress"));

        let phases: Vec<&str> = events
            .iter()
            .map(|event| event.body()["phase"].as_str().expect("a phase"))
            .collect();
        assert_eq!(phases.first(), Some(&"resolve"));
        assert_eq!(phases.last(), Some(&"done"));
        assert!(phases.contains(&"verify"));
        assert!(phases.contains(&"install"));

        assert!(events.iter().any(|event| {
            event.body()["phase"] == "download"
                && event.body()["abi"] == "android-arm64"
                && event.body()["percent"]
                    .as_f64()
                    .is_some_and(|percent| percent > 0.0 && percent <= 100.0)
        }));
        assert!(events.iter().all(|event| {
            event.body()["phase"] != "download"
                || event.body()["downloadedBytes"].as_u64().is_some()
        }));
    }

    #[test]
    fn the_asset_url_follows_the_mirror_layout() {
        let harness = Harness::new();
        let github = harness.server_cache("https://github.com/frida/frida/releases");
        let mirror = harness.server_cache("https://mirror.example/frida/");
        let default = harness.server_cache("");

        assert_eq!(
            github.asset_url(VERSION, Abi::Arm),
            "https://github.com/frida/frida/releases/download/17.16.4/frida-server-17.16.4-android-arm.xz"
        );
        assert_eq!(
            mirror.asset_url(VERSION, Abi::X86_64),
            "https://mirror.example/frida/17.16.4/frida-server-17.16.4-android-x86_64.xz"
        );
        assert_eq!(
            default.asset_url(VERSION, Abi::X86),
            format!(
                "{DEFAULT_MIRROR_BASE_URL}/download/17.16.4/frida-server-17.16.4-android-x86.xz"
            )
        );
    }

    #[test]
    fn an_explicit_url_overrides_the_mirror() {
        let harness = Harness::new();
        let cache = harness.server_cache("https://mirror.example/frida");
        let compressed = xz_bytes(PAYLOAD);
        let url = "https://cdn.example/frida-server-17.16.4-android-arm64.xz";
        harness.http().serve(url, compressed.clone());

        let artifact = cache
            .ensure(
                &ServerRequest::new(VERSION, "arm64-v8a", "job-url")
                    .with_digest(sha256_of(&compressed))
                    .with_url(url),
            )
            .expect("the explicit URL is used");

        assert_eq!(artifact.source, url);
        assert_eq!(harness.http().calls(), [url]);
    }

    #[test]
    fn lookup_github_release_digest_extracts_published_sha256_and_skips_custom_mirrors() {
        let harness = Harness::new();
        let digest = sha256_of(PAYLOAD);
        let api_url = format!("https://api.github.com/repos/frida/frida/releases/tags/{VERSION}");
        let body = serde_json::json!({
            "assets": [
                {
                    "name": format!("frida-server-{VERSION}-android-arm64.xz"),
                    "digest": format!("sha256:{digest}")
                },
                {
                    "name": format!("frida-server-{VERSION}-android-arm.xz"),
                    "digest": null
                }
            ]
        });
        harness
            .http()
            .serve(&api_url, serde_json::to_vec(&body).expect("json"));

        let official = harness.server_cache(DEFAULT_MIRROR_BASE_URL);
        assert_eq!(
            official.lookup_github_release_digest(VERSION, Abi::Arm64),
            Some(digest)
        );
        assert_eq!(
            official.lookup_github_release_digest(VERSION, Abi::Arm),
            None
        );

        let custom = harness.server_cache("https://mirror.example/frida");
        assert_eq!(
            custom.lookup_github_release_digest(VERSION, Abi::Arm64),
            None
        );
    }
}
