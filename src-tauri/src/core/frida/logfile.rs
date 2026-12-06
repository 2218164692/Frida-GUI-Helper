//! The session log file: naming, the bounded streaming writer, and export.
//!
//! Two questions this module answers, both of them about output that outlives
//! the UI:
//!
//! - **Where does it go?** [`default_log_dir`] is the one place the saved
//!   [`LoggingSettings`] becomes a directory, and [`session_log_filename`] is the
//!   one place a target and a session id become a file name. A target is
//!   attacker-adjacent input (`com.example.app`, a process name, a pid), so the
//!   stem keeps `[A-Za-z0-9._-]` and replaces everything else: a target can never
//!   steer the write out of the directory it was given.
//! - **How much is too much?** [`LogWriter`] appends through a `BufWriter` and
//!   stops at the configured cap, writing one `[log file cap reached]` footer and
//!   then nothing. A runaway script must not fill a disk, and it must not take
//!   the session down either — a full log file is a degraded feature, not a
//!   failed injection.
//!
//! The retained `LogRing` is deliberately *not* the source of truth for an
//! export: it holds a bounded window, while a long run's complete output is the
//! file [`export_logs`](super::Frida::export_logs) copies.

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use chrono::Utc;

use crate::core::storage::{LogSaveMode, LoggingSettings};
use crate::error::{AppError, ErrorCode};
use crate::events::{LogLevel, LogStream};
use crate::platform::Platform;

use super::{SessionId, SessionLogEntry};

/// Directory under the application's configuration root that holds session logs.
pub const LOG_DIR_NAME: &str = "logs";

/// The one line a capped file ends with.
pub const CAP_FOOTER: &str = "[log file cap reached]\n";

/// Buffer the writer batches through; every line is flushed regardless.
const WRITE_BUFFER_BYTES: usize = 8 * 1024;

/// Bytes one copy step reads at a time.
const COPY_CHUNK_BYTES: usize = 64 * 1024;

/// Longest target stem kept in a generated file name.
const MAX_STEM_CHARS: usize = 48;

/// Extension that marks a path as the log file itself rather than its directory.
const LOG_EXTENSION: &str = "log";

/// The directory session logs are written into, as the saved settings describe it.
///
/// `CustomDir` with a blank path falls back to the application directory rather
/// than leaving the decision to the process working directory, which a shortcut
/// launch and a terminal launch disagree about.
///
/// # Errors
///
/// [`ErrorCode::Internal`] when the platform cannot report a configuration root.
pub fn default_log_dir(
    platform: &dyn Platform,
    logging: &LoggingSettings,
) -> Result<PathBuf, AppError> {
    let custom = logging.custom_dir.trim();
    if logging.mode == LogSaveMode::CustomDir && !custom.is_empty() {
        return Ok(PathBuf::from(custom));
    }

    Ok(platform.config_dir()?.join(LOG_DIR_NAME))
}

/// The file one session's output is written to inside `dir`.
///
/// The stem is the target reduced to `[A-Za-z0-9._-]`; the timestamp makes a
/// second run of the same target its own file, and the session id makes two runs
/// in the same second distinguishable.
#[must_use]
pub fn session_log_filename(target: &str, session_id: &SessionId) -> String {
    let stem: String = target
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .take(MAX_STEM_CHARS)
        .collect();
    let stem = stem.trim_matches(|character| matches!(character, '.' | '_'));

    let stem = if stem.is_empty() { "session" } else { stem };
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");

    format!("{stem}_{stamp}_{session_id}.log")
}

/// The file a request's `log_file` names.
///
/// A path ending in `.log` is the file itself; anything else is the directory the
/// session's own file is created in, named by [`session_log_filename`]. That is
/// what lets the settings panel hand over a directory before the session id that
/// the file name carries exists.
#[must_use]
pub fn session_log_path(requested: &Path, target: &str, session_id: &SessionId) -> PathBuf {
    let names_file = requested
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case(LOG_EXTENSION));

    if names_file {
        return requested.to_path_buf();
    }

    requested.join(session_log_filename(target, session_id))
}

/// Resolves a relative `-o`/`--output` target against `base_dir`, in place.
///
/// `frida -o output.txt` writes into the process working directory, which for a
/// desktop shell is wherever it happened to be launched. A user who configured a
/// log directory expects the file there instead. Both spellings of the flag are
/// resolved — `-o FILE`, `--output FILE`, and `--output=FILE` — and only a
/// relative path is touched: a path that climbs out of `base_dir` with `..` is
/// left exactly as the user wrote it rather than silently redirected.
pub fn resolve_cli_output_args(extra_args: &mut [String], base_dir: &Path) {
    if !extra_args.iter().any(|argument| {
        argument == "-o" || argument == "--output" || argument.starts_with("--output=")
    }) {
        return;
    }

    // A directory that does not exist cannot be resolved into predictably, so the
    // arguments are left untouched and the CLI reports its own error.
    if fs::create_dir_all(base_dir).is_err() {
        return;
    }

    let mut index = 0;
    while index < extra_args.len() {
        if extra_args[index] == "-o" || extra_args[index] == "--output" {
            if let Some(resolved) = extra_args
                .get(index + 1)
                .and_then(|value| resolve_output_path(value, base_dir))
            {
                extra_args[index + 1] = resolved;
            }
            index += 2;
            continue;
        }

        if let Some(value) = extra_args[index]
            .strip_prefix("--output=")
            .map(str::to_owned)
        {
            if let Some(resolved) = resolve_output_path(&value, base_dir) {
                extra_args[index] = format!("--output={resolved}");
            }
        }

        index += 1;
    }
}

/// One relative output path resolved against `base_dir`, or `None` to keep it.
fn resolve_output_path(value: &str, base_dir: &Path) -> Option<String> {
    let candidate = Path::new(value.trim());

    if candidate.as_os_str().is_empty() || candidate.is_absolute() {
        return None;
    }

    // `..` is refused outright: resolving `../../etc/passwd` "safely" is not a
    // thing, and a traversal the user wrote by hand is not ours to rewrite.
    if candidate.components().any(|component| {
        matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return None;
    }

    Some(base_dir.join(candidate).to_string_lossy().into_owned())
}

/// One line in the documented `[timestamp] [level] [stream] message` shape.
#[must_use]
pub(crate) fn format_log_line(entry: &SessionLogEntry) -> String {
    format!(
        "[{}] [{}] [{}] {}\n",
        entry.timestamp,
        level_label(entry.level),
        stream_label(entry.stream),
        entry.message
    )
}

/// The wire string a level is recorded under.
fn level_label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

/// The wire string a stream is recorded under.
fn stream_label(stream: LogStream) -> &'static str {
    match stream {
        LogStream::Stdout => "stdout",
        LogStream::Stderr => "stderr",
        LogStream::System => "system",
    }
}

/// The streaming writer behind one session's log file.
///
/// Every append is flushed, so a tail (`Get-Content -Wait`, `tail -f`) sees each
/// line as it happens instead of when the buffer fills.
#[derive(Debug)]
pub(crate) struct LogWriter {
    file: BufWriter<File>,
    written: u64,
    max_bytes: u64,
    capped: bool,
}

impl LogWriter {
    /// Creates the file, its parent directories, and its owner-only permissions.
    ///
    /// The mode is `append`: a restart told to write into the same file extends
    /// it rather than silently discarding the run before it.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the directory or file cannot be created, or
    /// when the file cannot be restricted to its owner — a world-readable log is
    /// a privacy failure, so it fails closed.
    pub(crate) fn create(
        platform: &dyn Platform,
        path: &Path,
        max_bytes: u64,
    ) -> Result<Self, AppError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| {
                AppError::new(
                    ErrorCode::StorageIo,
                    "The session log directory could not be created",
                )
                .with_detail(error.to_string())
            })?;
        }

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| {
                AppError::new(
                    ErrorCode::StorageIo,
                    "The session log file could not be opened",
                )
                .with_detail(error.to_string())
            })?;

        platform.set_private_file_permissions(path)?;

        let written = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        // A cap of zero would write the footer and nothing else, which is never
        // what a request means; one byte is the smallest honest cap.
        let max_bytes = max_bytes.max(1);

        Ok(Self {
            file: BufWriter::with_capacity(WRITE_BUFFER_BYTES, file),
            written,
            max_bytes,
            capped: written >= max_bytes,
        })
    }

    /// Appends one entry, or the footer that announces the cap.
    ///
    /// Returns how many bytes the file grew by; zero once it is capped.
    pub(crate) fn append(&mut self, entry: &SessionLogEntry) -> std::io::Result<u64> {
        if self.capped {
            return Ok(0);
        }

        let line = format_log_line(entry);
        let bytes = line.len() as u64;

        if self.written.saturating_add(bytes) > self.max_bytes {
            self.capped = true;
            self.file.write_all(CAP_FOOTER.as_bytes())?;
            self.file.flush()?;

            return Ok(CAP_FOOTER.len() as u64);
        }

        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        self.written += bytes;

        Ok(bytes)
    }

    /// Pushes buffered bytes to the file without closing it.
    pub(crate) fn flush(&mut self) {
        let _ = self.file.flush();
    }

    /// Whether the file already reached its cap.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_capped(&self) -> bool {
        self.capped
    }
}

/// The number of lines and bytes one file occupies on disk.
///
/// A file whose last line has no terminator still counts as one line, so an
/// export never reports fewer lines than a user can see.
///
/// # Errors
///
/// [`ErrorCode::StorageIo`] when the file cannot be read.
pub(crate) fn file_stats(source: &Path) -> Result<(usize, u64), AppError> {
    let mut reader = File::open(source).map_err(|error| {
        AppError::new(
            ErrorCode::StorageIo,
            "The session log file could not be read",
        )
        .with_detail(error.to_string())
    })?;

    let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
    let mut newlines = 0_usize;
    let mut bytes = 0_u64;
    let mut last = None;

    loop {
        let read = reader.read(&mut buffer).map_err(|error| {
            AppError::new(
                ErrorCode::StorageIo,
                "The session log file could not be read",
            )
            .with_detail(error.to_string())
        })?;
        if read == 0 {
            break;
        }

        let chunk = &buffer[..read];
        newlines += chunk.iter().filter(|byte| **byte == b'\n').count();
        bytes += read as u64;
        last = chunk.last().copied();
    }

    let lines = if bytes > 0 && last != Some(b'\n') {
        newlines + 1
    } else {
        newlines
    };

    Ok((lines, bytes))
}

/// Copies the complete `source` file to `destination`, atomically.
///
/// The copy streams through a fixed buffer — a log file may be hundreds of
/// megabytes, so it is never read whole — into a temp file beside the
/// destination, which is restricted to its owner and renamed into place. A crash
/// therefore leaves either the previous export or the new one.
///
/// # Errors
///
/// [`ErrorCode::StorageIo`] when either file cannot be read or written. Copying a
/// file onto itself is the caller's case to refuse — `export_logs` reports the
/// source's stats instead of rewriting it.
pub(crate) fn copy_log(
    platform: &dyn Platform,
    source: &Path,
    destination: &Path,
) -> Result<(usize, u64), AppError> {
    let parent = ensure_parent(destination)?;
    let mut reader = File::open(source).map_err(|error| {
        AppError::new(
            ErrorCode::StorageIo,
            "The session log file could not be read",
        )
        .with_detail(error.to_string())
    })?;
    let mut temp = TempLogFile::create(platform, parent, destination)?;

    let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
    let mut lines = 0_usize;
    let mut bytes = 0_u64;
    let mut last = None;

    loop {
        let read = reader.read(&mut buffer).map_err(|error| {
            AppError::new(
                ErrorCode::StorageIo,
                "The session log file could not be read",
            )
            .with_detail(error.to_string())
        })?;
        if read == 0 {
            break;
        }

        let chunk = &buffer[..read];
        lines += chunk.iter().filter(|byte| **byte == b'\n').count();
        bytes += read as u64;
        last = chunk.last().copied();

        temp.file.write_all(chunk).map_err(|error| {
            AppError::new(ErrorCode::StorageIo, "The log export could not be written")
                .with_detail(error.to_string())
        })?;
    }

    if bytes > 0 && last != Some(b'\n') {
        lines += 1;
    }

    temp.commit()?;

    Ok((lines, bytes))
}

/// Writes the retained ring lines to `destination`, atomically.
///
/// Used when a session has no complete file on disk: the export is then what the
/// application still remembers, which is why the exported file is the same text
/// the terminal tab shows.
///
/// # Errors
///
/// [`ErrorCode::StorageIo`] when the destination cannot be written.
pub(crate) fn write_entries(
    platform: &dyn Platform,
    entries: &[SessionLogEntry],
    destination: &Path,
) -> Result<(usize, u64), AppError> {
    let parent = ensure_parent(destination)?;
    let mut temp = TempLogFile::create(platform, parent, destination)?;
    let mut bytes = 0_u64;

    for entry in entries {
        let line = format_log_line(entry);
        bytes += line.len() as u64;
        temp.file.write_all(line.as_bytes()).map_err(|error| {
            AppError::new(ErrorCode::StorageIo, "The log export could not be written")
                .with_detail(error.to_string())
        })?;
    }

    temp.commit()?;

    Ok((entries.len(), bytes))
}

/// Creates the directory that will hold `path`, returning it.
///
/// # Errors
///
/// [`ErrorCode::StorageIo`] when the directory cannot be created, and
/// [`ErrorCode::ParamsInvalid`] when `path` names no directory at all.
pub(crate) fn ensure_parent(path: &Path) -> Result<&Path, AppError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::ParamsInvalid,
                "The destination must name a file inside a directory",
            )
        })?;

    fs::create_dir_all(parent).map_err(|error| {
        AppError::new(
            ErrorCode::StorageIo,
            "The destination directory could not be created",
        )
        .with_detail(error.to_string())
    })?;

    Ok(parent)
}

/// A temp file that becomes the destination only when it is complete.
struct TempLogFile {
    file: File,
    path: PathBuf,
    destination: PathBuf,
    committed: bool,
}

impl TempLogFile {
    fn create(
        platform: &dyn Platform,
        parent: &Path,
        destination: &Path,
    ) -> Result<Self, AppError> {
        let mut attempt = 0_u32;

        loop {
            let path = parent.join(format!(
                ".{}.{}-{attempt}.tmp",
                destination
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "export".to_owned()),
                std::process::id()
            ));

            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    platform.set_private_file_permissions(&path)?;

                    return Ok(Self {
                        file,
                        path,
                        destination: destination.to_path_buf(),
                        committed: false,
                    });
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists && attempt < 16 => {
                    attempt += 1;
                }
                Err(error) => {
                    return Err(AppError::new(
                        ErrorCode::StorageIo,
                        "The log export could not be created",
                    )
                    .with_detail(error.to_string()))
                }
            }
        }
    }

    fn commit(mut self) -> Result<(), AppError> {
        self.file.flush().map_err(|error| {
            AppError::new(ErrorCode::StorageIo, "The log export could not be written")
                .with_detail(error.to_string())
        })?;
        fs::rename(&self.path, &self.destination).map_err(|error| {
            AppError::new(
                ErrorCode::StorageIo,
                "The log export could not be moved into place",
            )
            .with_detail(error.to_string())
        })?;
        self.committed = true;

        Ok(())
    }
}

impl Drop for TempLogFile {
    fn drop(&mut self) {
        // Best effort: a temp file left behind by a failed export is deleted, and
        // a failed delete must not mask the error the caller already has.
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::platform::fake::FakePlatform;

    fn id(raw: &str) -> SessionId {
        SessionId::from(raw)
    }

    fn entry(message: &str) -> SessionLogEntry {
        SessionLogEntry {
            session_id: id("s-1"),
            sequence: 1,
            timestamp: "2024-01-02T03:04:05.678Z".to_owned(),
            stream: LogStream::Stdout,
            level: LogLevel::Info,
            message: message.to_owned(),
            event_type: None,
            payload: None,
            data_base64: None,
            meta: false,
            line_number: None,
        }
    }

    fn platform() -> (Arc<FakePlatform>, PathBuf) {
        let fake = FakePlatform::new();
        let root = fake.dirs().config.clone();
        (Arc::new(fake), root)
    }

    #[test]
    fn a_target_stem_keeps_only_safe_filename_characters() {
        let name = session_log_filename("../../etc/passwd", &id("s-1"));

        assert!(
            name.starts_with("etc_passwd_"),
            "every separator becomes an underscore: {name}"
        );
        assert!(name.ends_with("_s-1.log"));
        assert!(!name.contains('/') && !name.contains('\\'));
    }

    #[test]
    fn a_blank_or_fully_replaced_target_still_produces_a_name() {
        for target in ["", "   ", "///", "\u{4e2d}\u{6587}"] {
            let name = session_log_filename(target, &id("s-2"));

            assert!(name.ends_with("_s-2.log"), "{name}");
            assert!(!name.starts_with('.'), "no hidden file: {name}");
            assert!(!name.contains('/') && !name.contains('\\'), "{name}");
        }

        assert!(session_log_filename("", &id("s-2")).starts_with("session_"));
    }

    #[test]
    fn a_generated_name_carries_a_timestamp_and_the_session_id() {
        let name = session_log_filename("com.example.app", &id("s-abc"));

        let suffix = "_s-abc.log";
        let stem = name.strip_suffix(suffix).expect("the id ends the name");
        let (target, stamp) = stem.rsplit_once('_').expect("a timestamp separator");

        assert_eq!(target, "com.example.app");
        assert_eq!(stamp.len(), 15, "YYYYMMDD-HHMMSS: {stamp}");
        assert!(stamp.chars().nth(8) == Some('-'));
    }

    #[test]
    fn a_custom_directory_wins_and_a_blank_one_falls_back_to_the_app_dir() {
        let (fake, config) = platform();
        let custom = LoggingSettings {
            mode: LogSaveMode::CustomDir,
            custom_dir: " D:/frida/logs ".to_owned(),
            ..LoggingSettings::default()
        };

        assert_eq!(
            default_log_dir(fake.as_ref(), &custom).expect("a custom dir"),
            PathBuf::from("D:/frida/logs")
        );

        for logging in [
            LoggingSettings {
                mode: LogSaveMode::CustomDir,
                custom_dir: "   ".to_owned(),
                ..LoggingSettings::default()
            },
            LoggingSettings {
                mode: LogSaveMode::AppDir,
                custom_dir: "D:/frida/logs".to_owned(),
                ..LoggingSettings::default()
            },
            LoggingSettings::default(),
        ] {
            assert_eq!(
                default_log_dir(fake.as_ref(), &logging).expect("the app dir"),
                config.join(LOG_DIR_NAME)
            );
        }
    }

    #[test]
    fn a_path_ending_in_log_is_the_file_and_anything_else_is_its_directory() {
        let directory = Path::new("D:/frida/logs");
        let file = Path::new("D:/frida/logs/own.LOG");

        assert_eq!(
            session_log_path(file, "demo", &id("s-1")),
            file.to_path_buf()
        );

        let resolved = session_log_path(directory, "demo", &id("s-1"));
        assert_eq!(resolved.parent(), Some(directory));
        assert!(resolved
            .file_name()
            .is_some_and(|name| name.to_string_lossy().ends_with("_s-1.log")));
    }

    #[test]
    fn a_relative_output_flag_is_resolved_into_the_log_directory() {
        let (_fake, config) = platform();
        let base = config.join(LOG_DIR_NAME);
        let mut args = vec![
            "-o".to_owned(),
            "output.txt".to_owned(),
            "--output=other.json".to_owned(),
            "--output".to_owned(),
            "third.json".to_owned(),
            "--runtime=v8".to_owned(),
        ];

        resolve_cli_output_args(&mut args, &base);

        let expected = |name: &str| base.join(name).to_string_lossy().into_owned();
        assert_eq!(args[0], "-o");
        assert_eq!(args[1], expected("output.txt"));
        assert_eq!(args[2], format!("--output={}", expected("other.json")));
        assert_eq!(args[3], "--output");
        assert_eq!(args[4], expected("third.json"));
        assert_eq!(args[5], "--runtime=v8");
        assert!(base.is_dir(), "the directory is created for the CLI");
    }

    #[test]
    fn an_absolute_or_traversing_output_path_is_left_exactly_as_written() {
        let (_, config) = platform();
        let base = config.join(LOG_DIR_NAME);
        let absolute = if cfg!(windows) {
            "C:/logs/out.txt"
        } else {
            "/var/log/out.txt"
        };
        let mut args = vec![
            "-o".to_owned(),
            absolute.to_owned(),
            "-o".to_owned(),
            "../escape.txt".to_owned(),
            "-o".to_owned(),
            String::new(),
            "-o".to_owned(),
        ];

        resolve_cli_output_args(&mut args, &base);

        assert_eq!(
            args,
            ["-o", absolute, "-o", "../escape.txt", "-o", "", "-o"]
        );
    }

    #[test]
    fn arguments_without_an_output_flag_are_never_touched() {
        let (_, config) = platform();
        let mut args = vec!["-o".to_owned()];
        // A bare `-o` with no value must not panic or invent one.
        resolve_cli_output_args(&mut args, &config.join(LOG_DIR_NAME));
        assert_eq!(args, ["-o"]);

        let mut untouched = vec!["--runtime=v8".to_owned(), "--eternalize".to_owned()];
        resolve_cli_output_args(&mut untouched, &config.join(LOG_DIR_NAME));
        assert_eq!(untouched, ["--runtime=v8", "--eternalize"]);
    }

    #[test]
    fn every_line_is_written_in_the_documented_shape_and_flushed() {
        let (fake, config) = platform();
        let path = config.join(LOG_DIR_NAME).join("session.log");
        let mut writer =
            LogWriter::create(fake.as_ref(), &path, 1024).expect("the writer is created");

        writer.append(&entry("first")).expect("appended");
        writer
            .append(&SessionLogEntry {
                stream: LogStream::Stderr,
                level: LogLevel::Error,
                ..entry("second")
            })
            .expect("appended");

        let text = fs::read_to_string(&path).expect("the file is readable");
        assert_eq!(
            text,
            "[2024-01-02T03:04:05.678Z] [info] [stdout] first\n\
             [2024-01-02T03:04:05.678Z] [error] [stderr] second\n",
            "the timestamp makes a tail readable without the UI"
        );
    }

    #[test]
    fn the_cap_writes_one_footer_and_then_stops() {
        let (fake, config) = platform();
        let path = config.join("capped.log");
        let line_bytes = format_log_line(&entry("0123456789")).len() as u64;
        let mut writer = LogWriter::create(fake.as_ref(), &path, line_bytes + 5).expect("created");

        writer
            .append(&entry("0123456789"))
            .expect("the first line fits");
        assert!(!writer.is_capped());

        writer
            .append(&entry("0123456789"))
            .expect("the cap is announced");
        assert!(writer.is_capped());

        writer
            .append(&entry("0123456789"))
            .expect("a capped file reports no failure");
        writer.flush();

        let text = fs::read_to_string(&path).expect("the file is readable");
        assert_eq!(text.matches("0123456789").count(), 1);
        assert_eq!(text.matches(CAP_FOOTER).count(), 1);
        assert!(text.ends_with(CAP_FOOTER));
    }

    #[test]
    fn an_existing_file_is_extended_rather_than_truncated() {
        let (fake, config) = platform();
        let path = config.join("append.log");
        fs::write(&path, "earlier run\n").expect("the file exists");

        let mut writer =
            LogWriter::create(fake.as_ref(), &path, 4096).expect("the writer opens it");
        writer.append(&entry("this run")).expect("appended");

        let text = fs::read_to_string(&path).expect("the file is readable");
        assert!(text.starts_with("earlier run\n"));
        assert!(text.ends_with("this run\n"));
    }

    #[test]
    fn a_file_created_without_permission_is_refused_rather_than_written() {
        let (fake, config) = platform();
        fake.refuse_private_permissions();

        let error = LogWriter::create(fake.as_ref(), &config.join("denied.log"), 1024)
            .expect_err("a world-readable log is a privacy failure");

        assert_eq!(error.code, ErrorCode::StorageIo);
    }

    #[test]
    fn a_complete_file_is_copied_byte_for_byte_with_a_line_count() {
        let (fake, config) = platform();
        let source = config.join("source.log");
        let destination = config.join("export").join("copy.log");
        let content = "one\ntwo\nthree";
        fs::write(&source, content).expect("the source exists");

        let (lines, bytes) = copy_log(fake.as_ref(), &source, &destination).expect("copied");

        assert_eq!(lines, 3, "an unterminated tail is still a line");
        assert_eq!(bytes, content.len() as u64);
        assert_eq!(
            fs::read_to_string(&destination).expect("the copy is readable"),
            content
        );
        assert!(
            fs::read_dir(config.join("export"))
                .expect("the directory exists")
                .flatten()
                .all(|entry| !entry.file_name().to_string_lossy().ends_with(".tmp")),
            "the temp file is renamed, never left behind"
        );
    }

    #[test]
    fn an_empty_file_has_no_lines_and_an_error_is_reported() {
        let (fake, config) = platform();
        let empty = config.join("empty.log");
        fs::write(&empty, "").expect("the source exists");

        assert_eq!(file_stats(&empty).expect("stats"), (0, 0));
        assert_eq!(
            file_stats(&config.join("missing.log"))
                .expect_err("a missing file")
                .code,
            ErrorCode::StorageIo
        );

        let (lines, bytes) =
            copy_log(fake.as_ref(), &empty, &config.join("empty-copy.log")).expect("copied");
        assert_eq!((lines, bytes), (0, 0));
    }

    #[test]
    fn retained_entries_are_written_in_the_same_shape_as_the_live_file() {
        let (fake, config) = platform();
        let destination = config.join("logs").join("ring.log");

        let (lines, bytes) =
            write_entries(fake.as_ref(), &[entry("one"), entry("two")], &destination)
                .expect("written");

        assert_eq!(lines, 2);
        let text = fs::read_to_string(&destination).expect("the export is readable");
        assert_eq!(text.matches("[info] [stdout]").count(), 2);
        assert_eq!(bytes, text.len() as u64);
    }

    #[test]
    fn the_formatted_line_uses_the_wire_labels_the_dto_carries() {
        let formatted = format_log_line(&SessionLogEntry {
            stream: LogStream::System,
            level: LogLevel::Warn,
            ..entry("detached")
        });

        assert_eq!(
            formatted,
            "[2024-01-02T03:04:05.678Z] [warn] [system] detached\n"
        );
    }
}
