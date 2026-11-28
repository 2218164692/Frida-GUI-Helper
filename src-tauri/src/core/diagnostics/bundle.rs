//! The support archive (docs/ARCHITECTURE.md §4.7).
//!
//! A bundle is five text entries in one ZIP, and every one of them is redacted
//! and size-capped before it reaches the writer:
//!
//! | Entry              | Content                                             |
//! | ------------------ | --------------------------------------------------- |
//! | `report.json`      | version, timestamp, platform, device snapshot        |
//! | `logs.txt`         | the application log, with classification lines       |
//! | `frida-server.log` | the device-side server tail                          |
//! | `logcat-frida.txt` | the filtered logcat extract                          |
//! | `README.txt`       | what the archive is and what it therefore omits      |
//!
//! Two absences are deliberate and structural: the request has no field for an
//! environment block and none for a script source, so neither can be packaged by
//! accident, and `report.json` states the omission for whoever opens the file.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{SecondsFormat, Utc};
use serde::Serialize;

use super::redact::redact;
use super::LogEntry;
use crate::error::{AppError, ErrorCode};
use crate::events::LogLevel;
use crate::platform::Platform;

/// The entries every bundle carries, in archive order.
pub const ENTRIES: [&str; 5] = [
    "report.json",
    "logs.txt",
    "frida-server.log",
    "logcat-frida.txt",
    "README.txt",
];

/// Largest text one entry may contribute.
pub const MAX_ENTRY_BYTES: usize = 1024 * 1024;

/// Largest archive a bundle may produce.
pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;

/// Appended to an entry that exceeded [`MAX_ENTRY_BYTES`].
const TRUNCATION_MARKER: &str = "\n... [entry truncated by Frida GUI Helper]\n";

/// Stands in for an entry the caller had nothing to collect for.
const NOTHING_COLLECTED: &str = "Nothing was collected for this entry.\n";

/// What the archive never contains, stated inside it.
const EXCLUDED: [&str; 3] = ["environment variables", "script sources", "credentials"];

/// The archive's own README.
const README: &str = "\
Frida GUI Helper - diagnostic bundle
====================================

Contents
--------
  report.json       product version, generation time, platform, device snapshot
  logs.txt          the application log, including classified failures
  frida-server.log  the device-side frida-server tail
  logcat-frida.txt  the filtered logcat extract
  README.txt        this file

Redaction
---------
Every entry above was scrubbed before it was written. Device serials appear as
<DEVICE_SERIAL>, temp directories as <TEMP>, local and home paths as
<LOCAL_PATH> or <USER>, and bearer tokens as <TOKEN>. The device serial and the
host directories are replaced wherever they occur, including inside command
lines and log lines.

What is not here
----------------
  - No environment variables are collected or included.
  - No user script source is collected or included.
  - No credentials, tokens, or certificates are included.

A bundle is meant to be safe to attach to a bug report. If you still see
something you consider private, delete that part before sharing it.
";

/// Distinguishes temp files created inside one process.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Everything the caller collected for one archive.
///
/// There is deliberately no environment-block field and no script-source field:
/// the archive cannot carry what it never receives.
#[derive(Debug, Clone)]
pub struct BundleRequest {
    /// Where the archive is written. A missing `.zip` suffix is appended.
    pub destination: PathBuf,
    /// Product version reported in `report.json`.
    pub app_version: String,
    /// Device snapshot, absent when no device was selected.
    pub device: Option<DeviceReport>,
    /// Device-side `frida-server` tail, already collected by the caller.
    pub server_log: String,
    /// Filtered logcat extract, already collected by the caller.
    pub logcat: String,
    /// Additional values to scrub: the active serial, chosen tool paths.
    pub secrets: Vec<String>,
}

impl BundleRequest {
    /// A request that collects no device evidence yet.
    #[must_use]
    pub fn new(destination: impl Into<PathBuf>, app_version: impl Into<String>) -> Self {
        Self {
            destination: destination.into(),
            app_version: app_version.into(),
            device: None,
            server_log: String::new(),
            logcat: String::new(),
            secrets: Vec::new(),
        }
    }
}

/// The device facts a bundle reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceReport {
    /// The selected serial. Redacted before it is written.
    pub serial: String,
    /// `ro.build.version.release`.
    pub android_release: Option<String>,
    /// `ro.build.version.sdk`.
    pub sdk: Option<String>,
    /// `ro.product.cpu.abi`.
    pub abi: Option<String>,
    /// `getenforce`.
    pub selinux: Option<String>,
    /// `running`, `stopped`, `mismatch`, `unavailable`, or `degraded`.
    pub server_state: Option<String>,
    /// The version the device reports.
    pub server_version: Option<String>,
    /// The version the desktop CLI reports.
    pub cli_version: Option<String>,
    /// Whether the two versions agree.
    pub version_match: Option<bool>,
}

/// What a finished archive looks like from the outside.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleOutcome {
    /// The file that was written, with its final `.zip` suffix.
    pub path: PathBuf,
    /// Its size on disk.
    pub size_bytes: u64,
    /// How many replacements redaction made across every entry.
    pub redactions: u64,
}

/// `report.json`.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Report<'a> {
    app_version: &'a str,
    generated_at: String,
    platform: PlatformReport,
    device: Option<&'a DeviceReport>,
    excluded: [&'static str; 3],
}

#[derive(Debug, Serialize)]
struct PlatformReport {
    os: &'static str,
    arch: &'static str,
}

/// Writes one archive and reports what it contains.
pub(super) fn write(
    platform: &dyn Platform,
    request: &BundleRequest,
    logs: &str,
    base_secrets: &[String],
) -> Result<BundleOutcome, AppError> {
    let destination = normalize_destination(&request.destination)?;
    let secrets = collect_secrets(request, base_secrets);

    let report = Report {
        app_version: &request.app_version,
        generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true),
        platform: PlatformReport {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
        },
        device: request.device.as_ref(),
        excluded: EXCLUDED,
    };
    let report_json = serde_json::to_string_pretty(&report).map_err(|error| {
        AppError::internal("The diagnostic report could not be serialised")
            .with_detail(error.to_string())
    })?;

    let payloads = [
        (ENTRIES[0], report_json.as_str()),
        (ENTRIES[1], logs),
        (ENTRIES[2], request.server_log.as_str()),
        (ENTRIES[3], request.logcat.as_str()),
        (ENTRIES[4], README),
    ];

    let mut redactions = 0_u64;
    let mut archive = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));

    for (name, text) in payloads {
        let entry = prepare_entry(text, &secrets);
        redactions += entry.redactions;

        add_entry(&mut archive, name, &entry.text)?;
    }

    let archive = archive.finish().map_err(|error| {
        AppError::internal("The diagnostic bundle could not be assembled")
            .with_detail(error.to_string())
    })?;
    let bytes = archive.into_inner();

    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(
            AppError::internal("The diagnostic bundle would exceed the size limit")
                .with_detail(format!("{} bytes > {MAX_BUNDLE_BYTES} bytes", bytes.len())),
        );
    }

    write_atomically(platform, &destination, &bytes)?;
    let size_bytes = fs::metadata(&destination)?.len();

    Ok(BundleOutcome {
        path: destination,
        size_bytes,
        redactions,
    })
}

/// Adds one text entry to the archive.
fn add_entry(
    archive: &mut zip::ZipWriter<std::io::Cursor<Vec<u8>>>,
    name: &str,
    text: &str,
) -> Result<(), AppError> {
    archive
        .start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .unix_permissions(0o600),
        )
        .map_err(assembly_error)?;
    archive.write_all(text.as_bytes()).map_err(assembly_error)
}

fn assembly_error(error: impl std::fmt::Display) -> AppError {
    AppError::internal("The diagnostic bundle could not be assembled")
        .with_detail(error.to_string())
}

/// Formats the retained log lines for `logs.txt`.
///
/// The text is not redacted here: [`write`] redacts every entry, including this
/// one, with the same secrets, so there is exactly one redaction path.
pub(super) fn format_logs(entries: &[LogEntry]) -> String {
    use std::fmt::Write as _;

    let mut text = String::new();
    for entry in entries {
        let _ = writeln!(
            text,
            "[{}] {} {}: {}",
            entry.timestamp,
            level_name(entry.level).to_ascii_uppercase(),
            entry.source,
            entry.message
        );
        if let Some(finding) = &entry.finding {
            let _ = writeln!(
                text,
                "  diagnostic={} action={} recovery={}",
                finding.code.as_str(),
                finding.action,
                finding.recovery.kind.as_str()
            );
        }
    }
    text
}

fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

/// One entry after redaction and capping.
struct PreparedEntry {
    text: String,
    redactions: u64,
}

/// Redacts first, then caps: a cap applied before redaction could cut a serial
/// in half and leave a fragment behind.
fn prepare_entry(text: &str, secrets: &[String]) -> PreparedEntry {
    let text = if text.trim().is_empty() {
        NOTHING_COLLECTED
    } else {
        text
    };

    let redaction = redact(text, secrets);
    let text = if redaction.text.len() > MAX_ENTRY_BYTES {
        cap_entry(&redaction.text)
    } else {
        redaction.text
    };

    PreparedEntry {
        text,
        redactions: redaction.redactions as u64,
    }
}

fn cap_entry(text: &str) -> String {
    let limit = MAX_ENTRY_BYTES.saturating_sub(TRUNCATION_MARKER.len());

    let mut end = limit.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }

    let mut capped = text[..end].to_owned();
    capped.push_str(TRUNCATION_MARKER);
    capped
}

/// The values this archive must never contain.
fn collect_secrets(request: &BundleRequest, base_secrets: &[String]) -> Vec<String> {
    let mut secrets = base_secrets.to_vec();
    secrets.extend(request.secrets.iter().cloned());
    if let Some(device) = &request.device {
        secrets.push(device.serial.clone());
    }
    secrets
}

/// Appends `.zip` when the destination does not already name one.
fn normalize_destination(destination: &Path) -> Result<PathBuf, AppError> {
    let named = destination.file_name().is_some_and(|name| !name.is_empty());
    if !named {
        return Err(AppError::new(
            ErrorCode::ParamsInvalid,
            "A bundle destination is required",
        ));
    }

    let is_zip = destination
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"));
    if is_zip {
        return Ok(destination.to_path_buf());
    }

    let mut name = destination.as_os_str().to_owned();
    name.push(".zip");
    Ok(PathBuf::from(name))
}

/// Writes through a temp file in the destination directory, then renames.
fn write_atomically(
    platform: &dyn Platform,
    destination: &Path,
    bytes: &[u8],
) -> Result<(), AppError> {
    let directory = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(directory)?;

    let temp = directory.join(temp_name());
    let written = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()
    })();

    if let Err(error) = written {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }

    platform.set_private_file_permissions(&temp)?;

    if let Err(error) = fs::rename(&temp, destination) {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }

    Ok(())
}

fn temp_name() -> String {
    let sequence = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        ".frida-gui-helper-bundle-{}-{sequence}.tmp",
        std::process::id()
    )
}
