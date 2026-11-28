//! Digest verification, `.xz` decompression, and safe ZIP extraction
//! (docs/ARCHITECTURE.md §5.2, §5.3).
//!
//! Two properties matter here and nowhere else:
//!
//! - **Fail closed.** An artifact is installed only after its SHA-256 matched a
//!   digest the caller supplied; there is no "trust the mirror" branch.
//! - **Nothing escapes the target directory.** Every archive entry name is
//!   validated as a plain relative path before a byte is written, so `../evil`,
//!   `/etc/passwd`, `C:/Windows/system32`, a `dir/../../evil` chain, and a
//!   symlink entry are all refused before the filesystem is touched.

use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

use crate::error::{AppError, ErrorCode};

/// Largest archive one managed install may unpack (512 MiB).
pub const MAX_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;

/// Largest number of entries one archive may carry.
pub const MAX_ARCHIVE_ENTRIES: usize = 20_000;

/// File read size for hashing.
const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Distinguishes temp files created inside one process.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Lowercase hex SHA-256 of a file, streamed so a large artifact never has to
/// fit in memory.
///
/// # Errors
///
/// [`ErrorCode::StorageIo`] when the file cannot be read.
pub fn sha256_file(path: &Path) -> Result<String, AppError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; HASH_CHUNK_BYTES];

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    Ok(hex(&hasher.finalize()))
}

/// Normalises a published digest to lowercase hex.
///
/// Accepts the bare form, `sha256:<hex>`, and `SHA256=<hex>`; anything that is
/// not exactly 64 hex characters yields `None`, which callers must treat as
/// "no digest" and therefore refuse to install.
#[must_use]
pub fn normalize_sha256(raw: &str) -> Option<String> {
    let lowered = raw.trim().to_ascii_lowercase();
    let digest = lowered
        .strip_prefix("sha256:")
        .or_else(|| lowered.strip_prefix("sha256="))
        .unwrap_or(&lowered)
        .trim();

    (digest.len() == 64
        && digest
            .chars()
            .all(|character| character.is_ascii_hexdigit()))
    .then(|| digest.to_owned())
}

/// Writes `bytes` to `path` through a temp file in the same directory.
///
/// A digest record that survives as a half-written file is worse than a missing
/// one: the next cache hit would refuse it and re-fetch. The rename makes a new
/// record visible only once it is complete, and a failed rename removes the temp
/// file instead of leaking it beside the record.
pub(crate) fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let sequence = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "record".to_owned());
    let temp = path.with_file_name(format!(".{name}.{}-{sequence}.tmp", std::process::id()));

    fs::write(&temp, bytes)?;
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }

    Ok(())
}

/// Decompresses a `.xz` file into `destination`, returning the installed size.
///
/// # Errors
///
/// [`ErrorCode::DownloadFailed`] when the stream is not valid xz data;
/// [`ErrorCode::StorageIo`] when either file cannot be opened or written.
pub fn xz_decompress(source: &Path, destination: &Path) -> Result<u64, AppError> {
    let input = File::open(source)?;
    let mut reader = BufReader::new(input);
    let mut writer = BufWriter::new(File::create(destination)?);

    lzma_rs::xz_decompress(&mut reader, &mut writer).map_err(|error| {
        AppError::new(
            ErrorCode::DownloadFailed,
            "The downloaded artifact could not be decompressed",
        )
        .with_detail(format!("{error:?}"))
    })?;
    writer.flush()?;

    Ok(fs::metadata(destination)?.len())
}

/// Extracts a ZIP archive into `destination`, refusing anything that could
/// write outside it.
///
/// Returns the extracted entries as relative paths, so a caller can find the
/// executable an archive ships without walking the filesystem again.
///
/// # Errors
///
/// [`ErrorCode::DownloadFailed`] for an unsafe entry, a symlink, a truncated
/// entry, or an archive that exceeds the entry or size budget;
/// [`ErrorCode::StorageIo`] when the filesystem refuses a read or write.
pub fn extract_zip(archive: &Path, destination: &Path) -> Result<Vec<PathBuf>, AppError> {
    let file = File::open(archive)?;
    let mut zip =
        zip::ZipArchive::new(BufReader::new(file)).map_err(|error| invalid_archive(&error))?;

    if zip.len() > MAX_ARCHIVE_ENTRIES {
        return Err(invalid_archive(format_args!(
            "the archive carries {} entries",
            zip.len()
        )));
    }

    fs::create_dir_all(destination)?;
    let mut extracted = Vec::new();
    let mut total = 0_u64;

    for index in 0..zip.len() {
        let mut entry = zip
            .by_index(index)
            .map_err(|error| invalid_archive(&error))?;
        let relative = safe_relative_path(entry.name())?;
        let target = destination.join(&relative);

        // Defence in depth: the components are already validated, so this can
        // only fail if the join itself was rewritten.
        if !target.starts_with(destination) {
            return Err(unsafe_entry(entry.name()));
        }

        if entry.is_dir() {
            fs::create_dir_all(&target)?;
            continue;
        }

        if entry
            .unix_mode()
            .is_some_and(|mode| mode & 0o170_000 == 0o120_000)
        {
            return Err(unsafe_entry(entry.name()));
        }

        // A deflate stream may declare less than it expands to; one extra byte
        // is enough to detect that, and the running total bounds the archive.
        let declared = entry.size();
        total = total.saturating_add(declared);
        if total > MAX_EXTRACTED_BYTES {
            return Err(invalid_archive(format_args!(
                "the archive expands beyond {MAX_EXTRACTED_BYTES} bytes"
            )));
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut output = File::create(&target)?;
        let written = std::io::copy(&mut entry.by_ref().take(declared + 1), &mut output)?;
        if written != declared {
            return Err(invalid_archive(format_args!(
                "the entry {:?} does not match its declared size",
                entry.name()
            )));
        }

        extracted.push(relative);
    }

    Ok(extracted)
}

/// Validates an archive entry name and returns it as a relative path.
fn safe_relative_path(name: &str) -> Result<PathBuf, AppError> {
    let normalised = name.replace('\\', "/");

    if normalised.is_empty() || normalised.starts_with('/') {
        return Err(unsafe_entry(name));
    }
    // `C:/Windows/...` and `C:evil` are both absolute on Windows.
    if normalised.as_bytes().get(1) == Some(&b':') {
        return Err(unsafe_entry(name));
    }

    let mut relative = PathBuf::new();
    for component in normalised.split('/') {
        match component {
            "" | "." => continue,
            ".." => return Err(unsafe_entry(name)),
            // A colon opens an NTFS alternate data stream, which is not a file
            // in the target directory.
            component if component.contains(':') => return Err(unsafe_entry(name)),
            component => relative.push(component),
        }
    }

    // Defence in depth: after the component checks the path can only be plain
    // relative components, and asserting that keeps a future edit from quietly
    // allowing a prefix or a root.
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(unsafe_entry(name));
    }

    Ok(relative)
}

fn unsafe_entry(name: &str) -> AppError {
    AppError::new(
        ErrorCode::DownloadFailed,
        "The downloaded archive contains an unsafe path",
    )
    .with_detail(format!("refused the archive entry {name:?}"))
}

fn invalid_archive(detail: impl std::fmt::Display) -> AppError {
    AppError::new(
        ErrorCode::DownloadFailed,
        "The downloaded archive is not usable",
    )
    .with_detail(detail.to_string())
}

fn hex(bytes: &[u8]) -> String {
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push_str(&format!("{byte:02x}"));
    }
    encoded
}

/// Fixtures the toolchain tests build archives with.
///
/// They live beside the extraction code so the writer and the reader share one
/// definition of "a valid archive".
#[cfg(test)]
pub(crate) mod test_support {
    use std::fs::File;
    use std::io::{BufReader, BufWriter, Write};
    use std::path::Path;

    use sha2::{Digest, Sha256};
    use zip::write::SimpleFileOptions;

    /// Lowercase hex SHA-256 of `bytes`, for computing a fixture's digest.
    pub(crate) fn sha256_of(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Writes a ZIP with the given `(entry name, contents)` pairs.
    pub(crate) fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).expect("the fixture archive is created");
        let mut zip = zip::ZipWriter::new(BufWriter::new(file));

        for (name, contents) in entries {
            zip.start_file(
                *name,
                SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Deflated)
                    .unix_permissions(0o644),
            )
            .expect("the fixture entry starts");
            zip.write_all(contents)
                .expect("the fixture entry is written");
        }

        zip.finish().expect("the fixture archive is finished");
    }

    /// Compresses `bytes` into an xz stream the `.xz` reader accepts.
    pub(crate) fn xz_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut input = BufReader::new(bytes);
        let mut compressed = Vec::new();
        lzma_rs::xz_compress(&mut input, &mut compressed).expect("the fixture compresses");
        compressed
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{sha256_of, write_zip, xz_bytes};
    use super::*;
    use crate::platform::fake::FakePlatform;

    fn fixture(entries: &[(&str, &[u8])]) -> (FakePlatform, PathBuf, PathBuf) {
        let platform = FakePlatform::new();
        let archive = platform.root().join("fixture.zip");
        write_zip(&archive, entries);
        let destination = platform.root().join("out");

        (platform, archive, destination)
    }

    #[test]
    fn a_nested_archive_extracts_inside_the_target_directory() {
        let (platform, archive, destination) = fixture(&[
            ("platform-tools/adb.exe", b"binary"),
            ("platform-tools/notes.txt", b"read me"),
        ]);

        let extracted = extract_zip(&archive, &destination).expect("the archive extracts");

        assert_eq!(
            extracted,
            [
                PathBuf::from("platform-tools/adb.exe"),
                PathBuf::from("platform-tools/notes.txt"),
            ]
        );
        assert_eq!(
            fs::read(destination.join("platform-tools/adb.exe")).expect("the entry is written"),
            b"binary"
        );
        assert!(!platform.root().join("adb.exe").exists());
    }

    /// Every spelling of "this entry escapes" must be refused before the
    /// filesystem is touched: a partial extraction outside the target is the
    /// defect this test exists for.
    #[test]
    fn zip_slip_entries_are_refused_before_anything_is_written_outside() {
        for entry in [
            "../evil.txt",
            r"..\evil.txt",
            "dir/../../evil.txt",
            "/etc/evil.txt",
            "C:/evil.txt",
            "dir/payload.txt:stream",
        ] {
            let (platform, archive, destination) = fixture(&[(entry, b"pwned")]);

            let error =
                extract_zip(&archive, &destination).expect_err("an unsafe entry is refused");

            assert_eq!(error.code, ErrorCode::DownloadFailed, "entry {entry:?}");
            assert!(
                !platform.root().join("evil.txt").exists(),
                "entry {entry:?} escaped the target directory"
            );
            assert!(!destination.join("evil.txt").exists(), "entry {entry:?}");
        }
    }

    #[test]
    fn digests_are_normalised_or_reported_missing() {
        let hex = "a".repeat(64);

        assert_eq!(normalize_sha256(&hex).as_deref(), Some(hex.as_str()));
        assert_eq!(
            normalize_sha256(&format!("sha256:{}", hex.to_uppercase())).as_deref(),
            Some(hex.as_str())
        );
        assert_eq!(
            normalize_sha256(&format!("SHA256={hex}")).as_deref(),
            Some(hex.as_str())
        );
        assert_eq!(normalize_sha256(""), None);
        assert_eq!(normalize_sha256(&"a".repeat(63)), None);
        assert_eq!(normalize_sha256("not a digest"), None);
    }

    #[test]
    fn decompression_reproduces_the_original_bytes() {
        let platform = FakePlatform::new();
        let payload = b"frida-server payload ".repeat(200);
        let source = platform.root().join("archives/frida-server.xz");
        fs::create_dir_all(source.parent().expect("the archive directory"))
            .expect("the archive directory is created");
        fs::write(&source, xz_bytes(&payload)).expect("the xz fixture is written");
        let destination = platform.root().join("out/frida-server");
        fs::create_dir_all(destination.parent().expect("the output directory"))
            .expect("the output directory is created");

        let size = xz_decompress(&source, &destination).expect("the stream decompresses");

        assert_eq!(size, payload.len() as u64);
        assert_eq!(
            fs::read(&destination).expect("the binary is written"),
            payload
        );
    }

    #[test]
    fn a_stream_that_is_not_xz_is_a_download_failure() {
        let platform = FakePlatform::new();
        let source = platform.write_file("archives/broken.xz", "not an xz stream");
        let destination = platform.root().join("out/frida-server");
        fs::create_dir_all(destination.parent().expect("the output directory"))
            .expect("the output directory is created");

        let error = xz_decompress(&source, &destination).expect_err("the stream is invalid");

        assert_eq!(error.code, ErrorCode::DownloadFailed);
    }

    #[test]
    fn an_atomic_write_replaces_the_record_and_leaves_no_temp_file() {
        let platform = FakePlatform::new();
        let record = platform.write_file("records/meta.json", "old");

        write_atomically(&record, b"new record").expect("the record is written");

        assert_eq!(
            fs::read(&record).expect("the record is readable"),
            b"new record"
        );
        let strays: Vec<String> = fs::read_dir(record.parent().expect("the record directory"))
            .expect("the record directory is readable")
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name != "meta.json")
            .collect();
        assert!(strays.is_empty(), "a temp file was left behind: {strays:?}");
    }

    #[test]
    fn a_file_digest_matches_the_payload_digest() {
        let platform = FakePlatform::new();
        let path = platform.write_file("archives/payload.bin", "payload bytes");

        let digest = sha256_file(&path).expect("the file is readable");

        assert_eq!(digest, sha256_of(b"payload bytes"));
        assert_eq!(digest.len(), 64);
    }
}
