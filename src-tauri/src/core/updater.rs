//! `updater` — checking GitHub for a newer release and installing it
//! (docs/ARCHITECTURE.md §4.12).
//!
//! Two calls: [`Updater::check`] asks the project's GitHub release feed what the
//! newest version is, and [`Updater::install`] downloads that release's Windows
//! installer, verifies it against the release's own `SHA256SUMS`, and launches
//! it. The policy that makes the second one safe is the point of the module:
//!
//! - **Two origins, allowlisted.** Only the project's GitHub repository and
//!   `linux.do` may ever be opened in a browser, and a download must be an
//!   *asset of a release of this project*: a URL that names another repository,
//!   another host, another scheme, or an `@` userinfo is refused before a socket
//!   is opened.
//! - **Fail closed on a digest.** The checksum list is fetched **first**; a
//!   missing, malformed, or non-matching entry aborts the install and deletes the
//!   partial file. There is no "run it anyway" path, because a downloaded
//!   installer is the most dangerous artifact this application ever executes.
//! - **Bounded.** The release metadata read is capped at 2 MiB and the installer
//!   at 50 MiB, enforced while the bytes stream, so a hostile or broken server
//!   cannot exhaust memory or the disk.
//! - **Injected I/O.** Every byte arrives through [`UpdateTransport`], so every
//!   test here runs offline.
//!
//! The token and the installer's bytes never appear in an event: progress
//! carries the asset name, the byte counts, and the version, nothing else.

use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{AppError, ErrorCode};
use crate::events::{AppLog, EventPayload, EventSink, LogLevel, RuntimePhase, RuntimeProgress};
use crate::platform::Platform;

/// The GitHub repository releases are published from.
pub const GITHUB_REPO: &str = "2218164692/Frida-GUI-Helper";

/// The repository's human-facing URL.
pub const REPO_WEB_URL: &str = "https://github.com/2218164692/Frida-GUI-Helper";

/// The "latest release" endpoint of that repository.
pub const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/2218164692/Frida-GUI-Helper/releases/latest";

/// The only other origin the workbench may open, by product decision.
const COMMUNITY_URL: &str = "https://linux.do";

/// Correlates every progress event of one install.
pub const UPDATE_JOB_ID: &str = "app-update";

/// Distinguishes consecutive install attempts in the same session so retrying a
/// failed download produces a fresh progress row in the frontend reducer.
static UPDATE_JOB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Largest release metadata document the updater will read (2 MiB).
pub const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;

/// Largest installer the updater will download (50 MiB).
pub const MAX_INSTALLER_BYTES: u64 = 50 * 1024 * 1024;

/// Longest accepted URL, in bytes.
const MAX_URL_BYTES: usize = 2048;

/// Longest accepted installer file name, in characters.
const MAX_INSTALLER_NAME_CHARS: usize = 200;

/// Directory under the cache root that holds verified installers.
const UPDATES_DIR: &str = "updates";

/// Suffix that identifies the Windows NSIS installer among a release's assets.
const INSTALLER_SUFFIX: &str = "-setup.exe";

/// Asset name of the release's checksum list.
const SUMS_ASSET: &str = "SHA256SUMS";

/// Connect deadline inside the whole-request deadline.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Whole-request deadline for metadata; a download has its own, longer one.
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);

/// Whole-request deadline for the installer download.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Progress events are emitted at most once per this many percent.
const PROGRESS_STEP_PERCENT: f64 = 5.0;

/// Log source for updater lines.
const SOURCE: &str = "updater";

/// One update check as the wire carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    /// The version this build reports.
    pub current_version: String,
    /// The newest published version, without its leading `v`.
    pub latest_version: String,
    /// Whether `latest_version` is ahead of `current_version`.
    pub update_available: bool,
    /// The release's title, when it has one.
    pub release_name: String,
    /// The release's page on GitHub.
    pub release_url: String,
    /// RFC 3339 publication timestamp, verbatim from GitHub.
    pub published_at: String,
    /// Release notes, as Markdown.
    pub notes: String,
    /// File name of the Windows installer asset.
    pub installer_name: String,
    /// Download URL of that asset.
    pub installer_url: String,
    /// Declared size of that asset, in bytes; zero when unknown.
    pub installer_size: u64,
    /// Download URL of the release's `SHA256SUMS` asset.
    pub sha256_sums_url: String,
}

/// What the UI asks the updater to install.
///
/// Every field is echoed from a [`UpdateCheckResult`] the user just saw, so the
/// installer is identified by name and digest rather than by "the newest one":
/// a release published between the check and the click cannot swap the artifact
/// under the user.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInstallRequest {
    /// Version being installed.
    pub version: String,
    /// File name of the asset; also the digest list's key.
    pub installer_name: String,
    /// GitHub release-asset URL of the installer.
    pub installer_url: String,
    /// GitHub release-asset URL of `SHA256SUMS`.
    pub sha256_sums_url: String,
    /// The release page, offered when the installer cannot be launched.
    pub release_url: String,
}

/// The outcome of one verified download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInstallOutcome {
    /// Version that was installed.
    pub version: String,
    /// Where the verified installer was written.
    pub installer_path: String,
    /// The SHA-256 that was verified, lowercase hex.
    pub sha256: String,
    /// Whether the installer was started. `false` on Unix, where the user has to
    /// run the downloaded file themselves.
    pub launched: bool,
    /// The release page, so the UI can offer it either way.
    pub release_url: String,
}

/// Where the updater's bytes come from.
///
/// A trait rather than a `reqwest` call, so every branch — a digest mismatch, a
/// truncated download, a proxy rebuild — is testable without a network. The
/// future-free shape keeps the updater synchronous: it runs on a blocking task,
/// never on an async worker that a 50 MiB download would stall.
pub trait UpdateTransport: Send + Sync {
    /// Reads a small text document, never more than `limit` bytes.
    fn get_text(&self, url: &str, limit: usize) -> Result<String, AppError>;

    /// Streams `url` into `dest`, reporting progress as `(downloaded, total)`.
    ///
    /// `total` is zero when the server declared no length. Nothing larger than
    /// `limit` bytes may be written, and the file is left to the caller to delete.
    fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        limit: u64,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<u64, AppError>;

    /// Replaces the client so it follows `proxy_url`; empty means the OS proxy.
    fn set_proxy(&self, proxy_url: &str) -> Result<(), AppError>;
}

/// The production transport: `reqwest` over rustls, honouring the OS proxy.
pub struct ReqwestUpdateTransport {
    proxy_url: RwLock<String>,
    client: RwLock<reqwest::blocking::Client>,
}

impl ReqwestUpdateTransport {
    /// Builds a client that follows `proxy_url`, or the OS proxy when it is blank.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the proxy URL is unusable or the TLS
    /// backend cannot be initialised, matching how the resolver reports the same
    /// two failures.
    pub fn new(proxy_url: &str) -> Result<Self, AppError> {
        Ok(Self {
            proxy_url: RwLock::new(proxy_url.trim().to_owned()),
            client: RwLock::new(build_client(proxy_url, METADATA_TIMEOUT)?),
        })
    }

    fn read_client(&self) -> RwLockReadGuard<'_, reqwest::blocking::Client> {
        self.client
            .read()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn write_client(&self) -> RwLockWriteGuard<'_, reqwest::blocking::Client> {
        self.client
            .write()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// The proxy in force, so a one-off client can be built with the same policy.
    fn proxy_url(&self) -> String {
        self.proxy_url
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

impl std::fmt::Debug for ReqwestUpdateTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ReqwestUpdateTransport")
    }
}

/// Builds the blocking client every request in this module uses.
fn build_client(proxy_url: &str, timeout: Duration) -> Result<reqwest::blocking::Client, AppError> {
    let mut builder = reqwest::blocking::Client::builder()
        .user_agent(concat!(
            "Frida-GUI-Helper/",
            env!("CARGO_PKG_VERSION"),
            " (update client)"
        ))
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(timeout);

    let proxy_url = proxy_url.trim();
    if !proxy_url.is_empty() {
        let proxy = reqwest::Proxy::all(proxy_url).map_err(|error| {
            AppError::new(ErrorCode::DownloadFailed, "The proxy URL is not usable")
                .with_detail(error.to_string())
        })?;
        builder = builder.proxy(proxy);
    }

    builder.build().map_err(|error| {
        AppError::new(
            ErrorCode::DownloadFailed,
            "The update client could not be created",
        )
        .with_detail(error.to_string())
    })
}

impl UpdateTransport for ReqwestUpdateTransport {
    fn get_text(&self, url: &str, limit: usize) -> Result<String, AppError> {
        let client = self.read_client().clone();
        let mut response = client.get(url).send().map_err(|error| {
            AppError::new(
                ErrorCode::DownloadFailed,
                "The update check could not reach GitHub",
            )
            .with_detail(error.to_string())
        })?;

        if let Some(length) = response.content_length() {
            if length > limit as u64 {
                return Err(too_large(limit as u64));
            }
        }
        if !response.status().is_success() {
            return Err(AppError::new(
                ErrorCode::DownloadFailed,
                format!("GitHub answered with HTTP {}", response.status().as_u16()),
            ));
        }

        let mut body = Vec::new();
        let mut buffer = vec![0_u8; 16 * 1024];
        loop {
            let read = response.read(&mut buffer).map_err(|error| {
                AppError::new(
                    ErrorCode::DownloadFailed,
                    "The release description could not be read",
                )
                .with_detail(error.to_string())
            })?;
            if read == 0 {
                break;
            }
            if body.len() + read > limit {
                return Err(too_large(limit as u64));
            }
            body.extend_from_slice(&buffer[..read]);
        }

        String::from_utf8(body).map_err(|error| {
            AppError::new(
                ErrorCode::DownloadFailed,
                "The release description was not UTF-8 text",
            )
            .with_detail(error.to_string())
        })
    }

    fn download_to_file(
        &self,
        url: &str,
        dest: &Path,
        limit: u64,
        progress: &mut dyn FnMut(u64, u64),
    ) -> Result<u64, AppError> {
        // The metadata client's 30 s deadline is right for JSON and wrong for a
        // 50 MiB binary, so the download gets its own client over the same proxy.
        let client = build_client(&self.proxy_url(), DOWNLOAD_TIMEOUT)?;
        let mut response = client.get(url).send().map_err(|error| {
            AppError::new(
                ErrorCode::DownloadFailed,
                "The installer could not be downloaded",
            )
            .with_detail(error.to_string())
        })?;

        if !response.status().is_success() {
            return Err(AppError::new(
                ErrorCode::DownloadFailed,
                format!(
                    "The installer download answered with HTTP {}",
                    response.status().as_u16()
                ),
            ));
        }

        let total = response.content_length().unwrap_or(0);
        if total > limit {
            return Err(too_large(limit));
        }

        let mut file = fs::File::create(dest)?;
        let mut downloaded = 0_u64;
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            let read = response.read(&mut buffer).map_err(|error| {
                AppError::new(
                    ErrorCode::DownloadFailed,
                    "The installer download was interrupted",
                )
                .with_detail(error.to_string())
            })?;
            if read == 0 {
                break;
            }
            downloaded += read as u64;
            if downloaded > limit {
                return Err(too_large(limit));
            }
            file.write_all(&buffer[..read])?;
            progress(downloaded, total);
        }

        file.flush()?;
        Ok(downloaded)
    }

    fn set_proxy(&self, proxy_url: &str) -> Result<(), AppError> {
        let client = build_client(proxy_url, METADATA_TIMEOUT)?;
        *self
            .proxy_url
            .write()
            .unwrap_or_else(|error| error.into_inner()) = proxy_url.trim().to_owned();
        *self.write_client() = client;
        Ok(())
    }
}

/// The typed failure a caller sees when the updater is unusable.
fn checksum_failure(message: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::ChecksumMismatch, message)
}

/// The failure every size-cap breach produces, with the cap named.
fn too_large(limit: u64) -> AppError {
    AppError::new(
        ErrorCode::DownloadFailed,
        format!("The download exceeded the {limit} byte limit"),
    )
}

/// Builds a download URL check: an asset of a release of *this* project.
fn release_asset_url(raw: &str) -> Result<String, AppError> {
    let url = raw.trim();
    let prefix = format!("{REPO_WEB_URL}/releases/download/");

    let unusable = url.is_empty()
        || url.len() > MAX_URL_BYTES
        || !url.starts_with(&prefix)
        || url.chars().any(|character| {
            character.is_whitespace() || character.is_control() || character == '\\'
        })
        || url.contains('@')
        || url
            .split('/')
            .any(|segment| segment == ".." || segment == ".");

    if unusable {
        return Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "The update URL is not a GitHub release asset of this project",
        ));
    }

    Ok(url.to_owned())
}

/// Accepts only the two origins the product allows a browser to be opened on.
///
/// # Errors
///
/// [`ErrorCode::ParamsInvalid`] for any other scheme, host, subdomain, port, or
/// userinfo, and for whitespace or control characters.
pub fn allowlisted_external_url(raw: &str) -> Result<String, AppError> {
    // Deliberately not trimmed: a value with leading or trailing whitespace is a
    // pasted mistake, and accepting it would quietly open a URL the user did not
    // see. Every other rule below is on the raw string for the same reason.
    let url = raw;

    let well_formed = !url.is_empty()
        && url.len() <= MAX_URL_BYTES
        && !url.chars().any(|character| {
            character.is_whitespace() || character.is_control() || character == '\\'
        })
        && !url.contains('@');

    let under = |prefix: &str| url == prefix || url.starts_with(&format!("{prefix}/"));

    if !well_formed || !(under(REPO_WEB_URL) || under(COMMUNITY_URL)) {
        return Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "That link is not one of the addresses this application may open",
        ));
    }

    if url
        .split('/')
        .any(|segment| segment == ".." || segment == ".")
    {
        return Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "That link is not one of the addresses this application may open",
        ));
    }

    Ok(url.to_owned())
}

/// Parses `v?X.Y.Z`, splitting the numeric triple from a prerelease tag.
fn parse_version(raw: &str) -> Option<((u64, u64, u64), Option<String>)> {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    // Build metadata (`+sha`) carries no ordering information.
    let trimmed = trimmed.split('+').next().unwrap_or(trimmed);

    let (core, prerelease) = match trimmed.split_once('-') {
        Some((core, tag)) => (core, Some(tag.to_ascii_lowercase())),
        None => (trimmed, None),
    };

    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }

    Some(((major, minor, patch), prerelease))
}

/// Whether `latest` is a version the user should be offered over `current`.
///
/// A stable release outranks a prerelease of the same triple, so `2.0.1` beats
/// `2.0.1-beta`. Unparseable input is never "newer": a malformed tag must not
/// make the UI claim an update exists.
#[must_use]
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some((latest_core, latest_pre)) = parse_version(latest) else {
        return false;
    };
    let Some((current_core, current_pre)) = parse_version(current) else {
        return false;
    };

    if latest_core != current_core {
        return latest_core > current_core;
    }

    match (latest_pre, current_pre) {
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(latest_pre), Some(current_pre)) => latest_pre > current_pre,
        (None, None) => false,
    }
}

/// Reads the digest of `filename` out of a `SHA256SUMS` document.
///
/// Both the two-space and the binary (`*`) forms are accepted, in either case,
/// because different release pipelines produce each. Anything else — a malformed
/// digest, a line with no file name, or no line for `filename` — is `None`, and
/// the caller treats that as a failure rather than as \"unverified\".
#[must_use]
pub fn parse_sha256sums(contents: &str, filename: &str) -> Option<String> {
    let wanted = filename.trim();

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut fields = line.split_whitespace();
        let Some(digest) = fields.next() else {
            continue;
        };
        let Some(name) = fields.next() else {
            continue;
        };
        let name = name.strip_prefix('*').unwrap_or(name);

        if !name.eq_ignore_ascii_case(wanted) || !is_sha256_hex(digest) {
            continue;
        }

        return Some(digest.to_ascii_lowercase());
    }

    None
}

/// Whether `value` is exactly 64 hexadecimal digits.
fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|character| character.is_ascii_hexdigit())
}

/// Renders a digest as lowercase hex.
fn hex_digest(bytes: &[u8]) -> String {
    let mut rendered = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing into a `String` cannot fail; the result is discarded on purpose.
        let _ = write!(rendered, "{byte:02x}");
    }
    rendered
}

/// Hashes a file, refusing anything larger than `limit` bytes.
fn sha256_file(path: &Path, limit: u64) -> Result<String, AppError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut total = 0_u64;

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > limit {
            return Err(too_large(limit));
        }
        hasher.update(&buffer[..read]);
    }

    Ok(hex_digest(&hasher.finalize()))
}

/// One asset in the GitHub release JSON.
#[derive(Debug, Clone, Deserialize)]
struct ReleaseAsset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// The subset of GitHub's release JSON this module needs.
#[derive(Debug, Clone, Deserialize)]
struct Release {
    #[serde(default)]
    tag_name: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    published_at: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

impl Release {
    /// The version this release publishes, formatted as `X.Y.Z`.
    fn version(&self) -> String {
        self.tag_name
            .trim()
            .strip_prefix(['v', 'V'])
            .unwrap_or(self.tag_name.trim())
            .to_owned()
    }

    /// The Windows installer asset, if the release carries one.
    fn installer(&self) -> Option<&ReleaseAsset> {
        self.assets.iter().find(|asset| {
            asset.name.to_ascii_lowercase().ends_with(INSTALLER_SUFFIX)
                && !asset.browser_download_url.trim().is_empty()
        })
    }

    /// The `SHA256SUMS` asset, if the release carries one.
    fn sums(&self) -> Option<&ReleaseAsset> {
        self.assets.iter().find(|asset| {
            asset
                .name
                .to_ascii_lowercase()
                .contains(&SUMS_ASSET.to_ascii_lowercase())
                && !asset.browser_download_url.trim().is_empty()
        })
    }
}

/// The update engine: a platform seam, an event sink, and one transport.
pub struct Updater {
    platform: Arc<dyn Platform>,
    sink: Arc<dyn EventSink>,
    transport: Arc<dyn UpdateTransport>,
}

impl Updater {
    /// Builds the production updater, honouring the OS proxy.
    ///
    /// A saved proxy is applied by [`Updater::set_proxy`] once settings load;
    /// building the client here must not need the settings store.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the HTTP client cannot be created.
    pub fn new(platform: Arc<dyn Platform>, sink: Arc<dyn EventSink>) -> Result<Self, AppError> {
        let transport = Arc::new(ReqwestUpdateTransport::new("")?);

        Ok(Self {
            platform,
            sink,
            transport,
        })
    }

    /// Builds an updater over an injected transport, for tests.
    #[must_use]
    pub fn with_transport(
        platform: Arc<dyn Platform>,
        sink: Arc<dyn EventSink>,
        transport: Arc<dyn UpdateTransport>,
    ) -> Self {
        Self {
            platform,
            sink,
            transport,
        }
    }

    /// Replaces the proxy every later request uses.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the proxy URL is unusable; nothing is
    /// replaced in that case, so the previous client stays in force.
    pub fn set_proxy(&self, proxy_url: &str) -> Result<(), AppError> {
        self.transport.set_proxy(proxy_url)
    }

    /// Asks GitHub for the newest release and compares it with `current_version`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::DownloadFailed`] when the feed is unreachable, not JSON, or
    /// larger than [`MAX_METADATA_BYTES`], and when the newest release is newer
    /// but does not carry both a Windows installer and its checksum list — an
    /// update that cannot be verified is not offered.
    pub fn check(&self, current_version: &str) -> Result<UpdateCheckResult, AppError> {
        let body = self
            .transport
            .get_text(RELEASES_LATEST_URL, MAX_METADATA_BYTES)?;

        let release: Release = serde_json::from_str(&body).map_err(|error| {
            AppError::new(
                ErrorCode::DownloadFailed,
                "GitHub's release description could not be read",
            )
            .with_detail(error.to_string())
        })?;

        let latest_version = release.version();
        let update_available = is_newer_version(current_version, &latest_version);
        let installer = release.installer();
        let sums = release.sums();

        if update_available && (installer.is_none() || sums.is_none()) {
            return Err(AppError::new(
                ErrorCode::DownloadFailed,
                "The newest release does not carry a verifiable Windows installer yet",
            )
            .with_detail(format!(
                "release {latest_version} needs a *{INSTALLER_SUFFIX} asset and a {SUMS_ASSET} asset"
            )));
        }

        let release_url = if release.html_url.trim().is_empty() {
            REPO_WEB_URL.to_owned()
        } else {
            release.html_url.clone()
        };

        Ok(UpdateCheckResult {
            current_version: current_version.trim().to_owned(),
            latest_version,
            update_available,
            release_name: if release.name.trim().is_empty() {
                release.tag_name.trim().to_owned()
            } else {
                release.name.clone()
            },
            release_url,
            published_at: release.published_at.clone(),
            notes: release.body.clone(),
            installer_name: installer.map_or_else(String::new, |asset| asset.name.clone()),
            installer_url: installer.map_or_else(String::new, |asset| {
                asset.browser_download_url.trim().to_owned()
            }),
            installer_size: installer.map_or(0, |asset| asset.size),
            sha256_sums_url: sums.map_or_else(String::new, |asset| {
                asset.browser_download_url.trim().to_owned()
            }),
        })
    }

    /// Downloads, verifies, and launches one installer.
    ///
    /// The checksum list is fetched **first**: if it does not name
    /// `request.installer_name`, nothing is downloaded at all. A digest mismatch
    /// deletes the partial file and fails, so a corrupted or substituted
    /// installer never reaches the disk under its final name.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for an unusable file name or a URL that is
    /// not an asset of this project, [`ErrorCode::ChecksumMismatch`] when the
    /// digest is missing or wrong, and [`ErrorCode::DownloadFailed`] when the
    /// transfer fails or exceeds [`MAX_INSTALLER_BYTES`].
    pub fn install(
        &self,
        request: &UpdateInstallRequest,
    ) -> Result<UpdateInstallOutcome, AppError> {
        let job_id = format!(
            "{UPDATE_JOB_ID}-{}",
            UPDATE_JOB_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        match self.install_inner(request, &job_id) {
            Ok(outcome) => Ok(outcome),
            Err(error) => {
                self.progress(
                    &job_id,
                    RuntimePhase::Failed,
                    "install failed",
                    &request.version,
                    Some(&request.installer_name),
                    Some(error.message.clone()),
                    None,
                );
                Err(error)
            }
        }
    }

    fn install_inner(
        &self,
        request: &UpdateInstallRequest,
        job_id: &str,
    ) -> Result<UpdateInstallOutcome, AppError> {
        if request.version.trim().is_empty() {
            return Err(AppError::new(
                ErrorCode::ParamsInvalid,
                "The update request names no version",
            ));
        }

        let installer_name = validate_installer_name(&request.installer_name)?;
        let installer_url = release_asset_url(&request.installer_url)?;
        let sums_url = release_asset_url(&request.sha256_sums_url)?;
        let release_url = allowlisted_external_url(&request.release_url)?;
        if !(release_url == REPO_WEB_URL || release_url.starts_with(&format!("{REPO_WEB_URL}/"))) {
            return Err(AppError::new(
                ErrorCode::ParamsInvalid,
                "The update page is not this project's release page",
            ));
        }

        self.progress(
            job_id,
            RuntimePhase::Resolve,
            "reading the release checksums",
            &request.version,
            Some(&installer_name),
            None,
            None,
        );

        // First, before a single installer byte: what is this file supposed to
        // hash to? A release without that answer is not installable.
        let sums = self.transport.get_text(&sums_url, MAX_METADATA_BYTES)?;
        let expected = parse_sha256sums(&sums, &installer_name).ok_or_else(|| {
            checksum_failure(format!(
                "The SHA256SUMS of this release does not list {installer_name}"
            ))
            .with_detail("no digest means no verified installer, so nothing was downloaded")
        })?;

        let directory = self.updates_dir()?;
        let destination = directory.join(&installer_name);
        let partial = directory.join(format!("{installer_name}.part"));

        // A stale part file from an interrupted run must never be hashed.
        let _ = fs::remove_file(&partial);

        self.progress(
            job_id,
            RuntimePhase::Download,
            "downloading the installer",
            &request.version,
            Some(&installer_name),
            None,
            Some((0, 0)),
        );

        let mut last_percent = 0.0_f64;
        let download = self.transport.download_to_file(
            &installer_url,
            &partial,
            MAX_INSTALLER_BYTES,
            &mut |downloaded, total| {
                let percent = if total == 0 {
                    100.0
                } else {
                    (downloaded as f64 / total as f64) * 100.0
                };
                if percent - last_percent < PROGRESS_STEP_PERCENT && downloaded != total {
                    return;
                }
                last_percent = percent;
                self.progress(
                    job_id,
                    RuntimePhase::Download,
                    "downloading the installer",
                    &request.version,
                    Some(&installer_name),
                    None,
                    Some((downloaded, total)),
                );
            },
        );

        let downloaded = match download {
            Ok(downloaded) => downloaded,
            Err(error) => {
                let _ = fs::remove_file(&partial);
                return Err(error);
            }
        };

        self.progress(
            job_id,
            RuntimePhase::Verify,
            "verifying the SHA-256",
            &request.version,
            Some(&installer_name),
            None,
            Some((downloaded, downloaded)),
        );

        let actual = match sha256_file(&partial, MAX_INSTALLER_BYTES) {
            Ok(actual) => actual,
            Err(error) => {
                let _ = fs::remove_file(&partial);
                return Err(error);
            }
        };

        if actual != expected {
            let _ = fs::remove_file(&partial);
            return Err(checksum_failure(
                "The installer did not match the release's published SHA-256",
            )
            .with_detail(format!(
                "expected {expected}, downloaded bytes hash to {actual}; the partial file was deleted"
            )));
        }

        // Rename last: until this instant the verified bytes were never stored
        // under the name a user could double-click by mistake.
        if destination.is_file() {
            fs::remove_file(&destination)?;
        }
        fs::rename(&partial, &destination)?;

        self.progress(
            job_id,
            RuntimePhase::Install,
            "starting the installer",
            &request.version,
            Some(&installer_name),
            None,
            Some((downloaded, downloaded)),
        );

        let launched = match self.platform.launch_installer(&destination) {
            Ok(()) => true,
            Err(error) => {
                // The download is verified and saved; only the convenience of
                // starting it failed. On a Unix host that is the expected answer,
                // so it is reported rather than raised.
                AppLog::new(
                    LogLevel::Warn,
                    SOURCE,
                    format!(
                        "the installer was downloaded but could not be started: {}",
                        error.message
                    ),
                )
                .emit(self.sink.as_ref());
                false
            }
        };

        self.progress(
            job_id,
            RuntimePhase::Done,
            if launched {
                "the installer was started"
            } else {
                "the installer was downloaded; run it manually"
            },
            &request.version,
            Some(&installer_name),
            None,
            Some((downloaded, downloaded)),
        );

        Ok(UpdateInstallOutcome {
            version: request.version.trim().to_owned(),
            installer_path: destination.display().to_string(),
            sha256: expected,
            launched,
            release_url,
        })
    }

    /// Creates (and returns) `<cache>/updates`.
    fn updates_dir(&self) -> Result<PathBuf, AppError> {
        let directory = self.platform.cache_dir()?.join(UPDATES_DIR);
        fs::create_dir_all(&directory)?;
        Ok(directory)
    }

    /// Emits one progress event; byte counters are optional.
    #[allow(clippy::too_many_arguments)]
    fn progress(
        &self,
        job_id: &str,
        phase: RuntimePhase,
        stage: &str,
        version: &str,
        asset: Option<&str>,
        message: Option<String>,
        bytes: Option<(u64, u64)>,
    ) {
        let mut event = RuntimeProgress::new(job_id, phase, stage).with_version(version);
        if let Some(asset) = asset {
            event = event.with_asset(asset);
        }
        if let Some((downloaded, total)) = bytes {
            event = event.with_progress(downloaded, total);
        }
        if let Some(message) = message {
            event = event.with_message(message);
        }

        event.emit(self.sink.as_ref());
    }
}

/// Why a file name cannot be an installer this updater wrote.
fn validate_installer_name(raw: &str) -> Result<String, AppError> {
    // Not trimmed: the name is also the digest-list key and a file name, and
    // silently repairing one would pair the wrong bytes with the right line.
    let name = raw;

    let unusable = name.is_empty()
        || name.chars().count() > MAX_INSTALLER_NAME_CHARS
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        || !name.to_ascii_lowercase().ends_with(".exe");

    if unusable {
        return Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "The installer file name is not a plain .exe name",
        ));
    }

    Ok(name.to_owned())
}

#[cfg(test)]
pub use fake::FakeUpdateTransport;

#[cfg(test)]
mod fake {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use super::*;

    /// An in-memory [`UpdateTransport`] for the offline updater tests.
    ///
    /// A URL with no recorded answer fails instead of reaching the network, so a
    /// test that forgets a fixture fails loudly rather than downloading a real
    /// release.
    #[derive(Debug, Default)]
    pub struct FakeUpdateTransport {
        texts: Mutex<BTreeMap<String, String>>,
        files: Mutex<BTreeMap<String, Vec<u8>>>,
        downloads: Mutex<Vec<String>>,
        proxy: Mutex<String>,
    }

    impl FakeUpdateTransport {
        /// A transport that serves nothing yet.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Serves `body` as the text document at `url`.
        pub fn text(&self, url: impl Into<String>, body: impl Into<String>) -> &Self {
            self.lock(&self.texts).insert(url.into(), body.into());
            self
        }

        /// Serves `body` as the binary at `url`.
        pub fn file(&self, url: impl Into<String>, body: impl Into<Vec<u8>>) -> &Self {
            self.lock(&self.files).insert(url.into(), body.into());
            self
        }

        /// Every URL that was downloaded, in call order.
        #[must_use]
        pub fn downloads(&self) -> Vec<String> {
            self.lock(&self.downloads).clone()
        }

        /// The proxy URL the last [`UpdateTransport::set_proxy`] stored.
        #[must_use]
        pub fn proxy(&self) -> String {
            self.lock(&self.proxy).clone()
        }

        fn lock<'a, T>(&self, mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
            mutex.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl UpdateTransport for FakeUpdateTransport {
        fn get_text(&self, url: &str, limit: usize) -> Result<String, AppError> {
            let body = self.lock(&self.texts).get(url).cloned();
            match body {
                Some(body) if body.len() <= limit => Ok(body),
                Some(_) => Err(too_large(limit as u64)),
                None => Err(AppError::new(
                    ErrorCode::DownloadFailed,
                    format!("the fake update transport has no answer for {url}"),
                )),
            }
        }

        fn download_to_file(
            &self,
            url: &str,
            dest: &Path,
            limit: u64,
            progress: &mut dyn FnMut(u64, u64),
        ) -> Result<u64, AppError> {
            self.lock(&self.downloads).push(url.to_owned());
            let body = self.lock(&self.files).get(url).cloned().ok_or_else(|| {
                AppError::new(
                    ErrorCode::DownloadFailed,
                    format!("the fake update transport has no file for {url}"),
                )
            })?;

            if body.len() as u64 > limit {
                return Err(too_large(limit));
            }

            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(dest, &body)?;
            progress(body.len() as u64, body.len() as u64);

            Ok(body.len() as u64)
        }

        fn set_proxy(&self, proxy_url: &str) -> Result<(), AppError> {
            if proxy_url.trim() == "http://" {
                return Err(AppError::new(
                    ErrorCode::DownloadFailed,
                    "The proxy URL is not usable",
                ));
            }
            *self.lock(&self.proxy) = proxy_url.trim().to_owned();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EventName, RecordingEventSink};
    use crate::platform::fake::FakePlatform;

    /// The release feed as GitHub renders it, trimmed to the fields we read.
    const RELEASE: &str = r#"{
        "tag_name": "v2.0.1",
        "name": "Frida GUI Helper 2.0.1",
        "html_url": "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1",
        "published_at": "2025-01-02T03:04:05Z",
        "body": "Fixes the restricted-shell process list.",
        "assets": [
            {"name": "Frida-GUI-Helper_2.0.1_x64-setup.exe",
             "browser_download_url": "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/Frida-GUI-Helper_2.0.1_x64-setup.exe",
             "size": 11},
            {"name": "SHA256SUMS",
             "browser_download_url": "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/SHA256SUMS",
             "size": 128}
        ]
    }"#;

    /// The installer bytes every fixture serves.
    const INSTALLER: &[u8] = b"installer!";

    const INSTALLER_NAME: &str = "Frida-GUI-Helper_2.0.1_x64-setup.exe";

    fn installer_url() -> String {
        format!("https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/{INSTALLER_NAME}")
    }

    fn sums_url() -> String {
        "https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/SHA256SUMS"
            .to_owned()
    }

    fn release_url() -> String {
        "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1".to_owned()
    }

    /// The digest of [`INSTALLER`], computed rather than transcribed.
    fn installer_digest() -> String {
        hex_digest(&Sha256::digest(INSTALLER))
    }

    struct Harness {
        updater: Updater,
        transport: Arc<FakeUpdateTransport>,
        sink: Arc<RecordingEventSink>,
        platform: Arc<FakePlatform>,
    }

    fn harness() -> Harness {
        let platform = Arc::new(FakePlatform::new());
        let transport = Arc::new(FakeUpdateTransport::new());
        let sink = Arc::new(RecordingEventSink::new());
        let updater = Updater::with_transport(
            Arc::clone(&platform) as Arc<dyn Platform>,
            Arc::clone(&sink) as Arc<dyn crate::events::EventSink>,
            Arc::clone(&transport) as Arc<dyn UpdateTransport>,
        );

        Harness {
            updater,
            transport,
            sink,
            platform,
        }
    }

    fn request() -> UpdateInstallRequest {
        UpdateInstallRequest {
            version: "2.0.1".to_owned(),
            installer_name: INSTALLER_NAME.to_owned(),
            installer_url: installer_url(),
            sha256_sums_url: sums_url(),
            release_url: release_url(),
        }
    }

    /// Serves the release feed, the checksum list, and the installer.
    fn serve_release(harness: &Harness, sums: &str) {
        harness.transport.text(RELEASES_LATEST_URL, RELEASE);
        harness.transport.text(sums_url(), sums);
        harness.transport.file(installer_url(), INSTALLER.to_vec());
    }

    fn phases(harness: &Harness) -> Vec<String> {
        harness
            .sink
            .events()
            .into_iter()
            .filter(|event| event.name() == EventName::RuntimeProgress)
            .map(|event| event.into_body())
            .filter_map(|body| body["phase"].as_str().map(str::to_owned))
            .collect()
    }

    #[test]
    fn the_external_url_allowlist_names_exactly_two_origins() {
        for allowed in [
            REPO_WEB_URL,
            "https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v2.0.1",
            COMMUNITY_URL,
            "https://linux.do/t/topic/12345",
        ] {
            assert_eq!(
                allowlisted_external_url(allowed).as_deref(),
                Ok(allowed),
                "{allowed} must be allowed"
            );
        }

        for rejected in [
            "",
            "http://github.com/2218164692/Frida-GUI-Helper",
            "https://github.com/2218164692/Frida-GUI-Helper-other",
            "https://github.com.evil.test/2218164692/Frida-GUI-Helper",
            "https://github.com/2218164692/Frida-GUI-Helper/../../etc/passwd",
            "https://user@github.com/2218164692/Frida-GUI-Helper",
            "https://linux.do.evil.test/",
            "https://linux.do@evil.test/",
            "https://linux.do/ path",
            "https://linux.do/\n",
            "javascript:alert(1)",
            "file:///C:/Windows/System32/calc.exe",
        ] {
            assert_eq!(
                allowlisted_external_url(rejected)
                    .expect_err("the URL is not allowlisted")
                    .code,
                ErrorCode::ParamsInvalid,
                "{rejected:?}"
            );
        }
    }

    #[test]
    fn a_newer_version_is_a_plain_numeric_comparison() {
        assert!(is_newer_version("2.0.0", "2.0.1"));
        assert!(is_newer_version("2.0.0", "v2.0.1"));
        assert!(is_newer_version("2.0.9", "2.1.0"));
        assert!(is_newer_version("1.9.9", "2.0.0"));
        assert!(is_newer_version("2.0.0", "2.0.1-beta"));
        assert!(
            is_newer_version("2.0.1-beta", "2.0.1"),
            "a stable release outranks its own prerelease"
        );
        assert!(is_newer_version("2.0.1-alpha", "2.0.1-beta"));

        assert!(!is_newer_version("2.0.1", "2.0.1"));
        assert!(!is_newer_version("2.0.1", "v2.0.1"));
        assert!(!is_newer_version("2.0.1", "2.0.0"));
        assert!(!is_newer_version("2.0.1", "2.0.1-beta"));
        assert!(!is_newer_version("2.0.0", "not-a-version"));
        assert!(!is_newer_version("2.0.0", "2.0"));
        assert!(!is_newer_version("2.0.0", "2.0.0.1"));
    }

    #[test]
    fn a_sha256sums_document_is_read_in_either_published_form() {
        let digest = installer_digest();

        for line in [
            format!("{digest}  {INSTALLER_NAME}"),
            format!("{} *{INSTALLER_NAME}", digest.to_ascii_uppercase()),
            format!("DUMMY  other.exe\n{digest}\t{INSTALLER_NAME}\n"),
        ] {
            assert_eq!(
                parse_sha256sums(&line, INSTALLER_NAME).as_deref(),
                Some(digest.as_str()),
                "{line:?}"
            );
        }

        assert_eq!(parse_sha256sums("", INSTALLER_NAME), None);
        assert_eq!(parse_sha256sums("not-a-digest  x.exe", "x.exe"), None);
        assert_eq!(
            parse_sha256sums(&format!("{digest}  other.exe"), INSTALLER_NAME),
            None,
            "a digest for a different file is not this file's digest"
        );
        assert_eq!(
            parse_sha256sums(&digest, INSTALLER_NAME),
            None,
            "a line without a name proves nothing"
        );
    }

    #[test]
    fn check_reports_a_newer_release_with_its_assets() {
        let harness = harness();
        harness.transport.text(RELEASES_LATEST_URL, RELEASE);

        let result = harness.updater.check("2.0.0").expect("the feed answers");

        assert!(result.update_available);
        assert_eq!(result.current_version, "2.0.0");
        assert_eq!(result.latest_version, "2.0.1");
        assert_eq!(result.release_name, "Frida GUI Helper 2.0.1");
        assert_eq!(result.installer_name, INSTALLER_NAME);
        assert_eq!(result.installer_url, installer_url());
        assert_eq!(result.installer_size, 11);
        assert_eq!(result.sha256_sums_url, sums_url());
        assert!(result.notes.contains("restricted-shell"));
        assert_eq!(result.published_at, "2025-01-02T03:04:05Z");
    }

    #[test]
    fn check_reports_no_update_when_the_running_build_is_the_latest() {
        let harness = harness();
        harness.transport.text(RELEASES_LATEST_URL, RELEASE);

        let result = harness.updater.check("2.0.1").expect("the feed answers");

        assert!(!result.update_available);
        assert_eq!(result.latest_version, "2.0.1");
    }

    #[test]
    fn a_newer_release_without_a_verifiable_installer_is_not_offered() {
        let harness = harness();
        harness.transport.text(
            RELEASES_LATEST_URL,
            RELEASE.replace("\"SHA256SUMS\"", "\"notes.txt\"").replace(
                "\"browser_download_url\": \"https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/SHA256SUMS\"",
                "\"browser_download_url\": \"https://github.com/2218164692/Frida-GUI-Helper/releases/download/v2.0.1/notes.txt\"",
            ),
        );

        let error = harness
            .updater
            .check("2.0.0")
            .expect_err("there is nothing verified to install");

        assert_eq!(error.code, ErrorCode::DownloadFailed);
        assert!(error.message.contains("verifiable"), "{}", error.message);
    }

    #[test]
    fn the_installer_is_downloaded_verified_and_launched() {
        let harness = harness();
        let digest = installer_digest();
        serve_release(&harness, &format!("{digest}  {INSTALLER_NAME}\n"));

        let outcome = harness
            .updater
            .install(&request())
            .expect("the install succeeds");

        let destination = harness
            .platform
            .cache_dir()
            .expect("cache dir")
            .join(UPDATES_DIR)
            .join(INSTALLER_NAME);

        assert_eq!(outcome.version, "2.0.1");
        assert_eq!(outcome.sha256, digest);
        assert!(outcome.launched);
        assert_eq!(outcome.installer_path, destination.display().to_string());
        assert_eq!(outcome.release_url, release_url());
        assert_eq!(
            fs::read(&destination).expect("the installer is saved"),
            INSTALLER
        );
        assert!(
            !destination.with_extension("exe.part").exists(),
            "the partial file is renamed away, never left behind"
        );
        assert_eq!(harness.platform.launched_installers(), [destination]);
        assert_eq!(harness.transport.downloads(), [installer_url()]);

        let phases = phases(&harness);
        for expected in ["resolve", "download", "verify", "install", "done"] {
            assert!(
                phases.iter().any(|phase| phase == expected),
                "missing the {expected} phase: {phases:?}"
            );
        }
        let bodies = harness.sink.events();
        let done = bodies.last().expect("the last event is the finish").body();
        let job_id = done["jobId"].as_str().unwrap_or("");
        assert!(
            job_id.starts_with(&format!("{UPDATE_JOB_ID}-")),
            "expected {UPDATE_JOB_ID}-* jobId, got {job_id:?}"
        );
        assert_eq!(done["phase"], serde_json::json!("done"));
        assert_eq!(done["asset"], serde_json::json!(INSTALLER_NAME));
    }

    #[test]
    fn a_checksum_list_without_the_installer_fails_closed_before_downloading() {
        let harness = harness();
        harness.transport.text(RELEASES_LATEST_URL, RELEASE);
        harness.transport.text(
            sums_url(),
            format!("{}  something-else.exe\n", installer_digest()),
        );
        harness.transport.file(installer_url(), INSTALLER.to_vec());

        let error = harness
            .updater
            .install(&request())
            .expect_err("a missing digest is fatal");

        assert_eq!(error.code, ErrorCode::ChecksumMismatch);
        assert!(
            harness.transport.downloads().is_empty(),
            "nothing is downloaded when its digest is unknown"
        );
        assert!(harness.platform.launched_installers().is_empty());
        let phases = phases(&harness);
        assert_eq!(
            phases.last().map(String::as_str),
            Some("failed"),
            "{phases:?}"
        );
        assert!(
            !phases.iter().any(|phase| phase == "download"),
            "the checksum is read before anything is downloaded: {phases:?}"
        );
    }

    #[test]
    fn a_tampered_installer_is_deleted_and_never_launched() {
        let harness = harness();
        let other = hex_digest(&Sha256::digest(b"some other build"));
        serve_release(&harness, &format!("{other}  {INSTALLER_NAME}\n"));

        let error = harness
            .updater
            .install(&request())
            .expect_err("the bytes do not match");

        assert_eq!(error.code, ErrorCode::ChecksumMismatch);
        assert!(harness.platform.launched_installers().is_empty());

        let directory = harness
            .platform
            .cache_dir()
            .expect("cache dir")
            .join(UPDATES_DIR);
        let entries: Vec<String> = fs::read_dir(&directory)
            .expect("the updates directory exists")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            entries.is_empty(),
            "the partial file must be deleted, found {entries:?}"
        );
        assert!(phases(&harness).contains(&"failed".to_owned()));
    }

    #[test]
    fn an_installer_name_that_is_a_path_is_refused() {
        for name in [
            "../helper-setup.exe",
            "sub/dir/helper-setup.exe",
            "sub\\helper-setup.exe",
            "helper-setup.exe ",
            "helper-setup.zip",
            "",
            "helper\nsetup.exe",
        ] {
            let harness = harness();
            let mut candidate = request();
            candidate.installer_name = name.to_owned();

            let error = harness
                .updater
                .install(&candidate)
                .expect_err("the name is not a plain file name");

            assert_eq!(error.code, ErrorCode::ParamsInvalid, "{name:?}");
            assert!(harness.transport.downloads().is_empty());
            assert!(harness.platform.launched_installers().is_empty());
        }
    }

    #[test]
    fn an_installer_url_from_another_origin_is_refused() {
        let harness = harness();
        let mut candidate = request();
        candidate.installer_url =
            "https://evil.test/2218164692/Frida-GUI-Helper/releases/download/x/setup.exe"
                .to_owned();

        let error = harness
            .updater
            .install(&candidate)
            .expect_err("the URL is not an asset of this project");

        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(harness.transport.downloads().is_empty());
    }

    #[test]
    fn the_transport_proxy_is_replaceable_and_rejects_an_unusable_url() {
        let harness = harness();

        harness
            .updater
            .set_proxy("http://127.0.0.1:7890")
            .expect("a proxy");
        assert_eq!(harness.transport.proxy(), "http://127.0.0.1:7890");

        harness.updater.set_proxy("").expect("clearing the proxy");
        assert_eq!(harness.transport.proxy(), "");

        let error = harness
            .updater
            .set_proxy("http://")
            .expect_err("a proxy with no host is unusable");
        assert_eq!(error.code, ErrorCode::DownloadFailed);
    }
}
