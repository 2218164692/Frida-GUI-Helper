//! Materialisation, privacy, and expiry of the per-session hook script.
//!
//! A Frida session hands the CLI a file, so the file is the one piece of a
//! session that outlives the process: it holds the user's script, which may name
//! a package, a path, or a key. Three rules follow, and none of them is optional:
//!
//! - **Private.** The file is written with owner-only permissions through the
//!   platform seam, and lives in a `process-<pid>` directory under the app's own
//!   temp root, so one app instance never reads another's scripts.
//! - **Removed.** Every exit path — normal exit, `stop`, `restart`,
//!   `stop_all_and_wait`, a shut-down deadline, and dropping the session —
//!   removes the file and then the now-empty process directory.
//! - **Forgotten.** A crash leaves files behind, so startup prunes hooks older
//!   than a week. Pruning touches only `hook-*.js` inside `process-*` entries of
//!   our own temp root.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::error::{AppError, ErrorCode};
use crate::platform::Platform;

use super::SessionId;

/// Prefix of the per-process directory that holds this instance's scripts.
const PROCESS_PREFIX: &str = "process-";

/// Prefix and suffixes a file must have before pruning may delete it.
///
/// The bridge runner and its configuration are materialised beside the hook so a
/// single cleanup removes a whole session: a `.py` or `.json` left behind is the
/// same privacy problem as a `.js` left behind.
const HOOK_PREFIX: &str = "hook-";
const HOOK_SUFFIXES: [&str; 3] = [".js", ".py", ".json"];

/// How long an orphaned hook script survives a crashed run.
pub const STALE_AFTER: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// One materialised script, removed when it is dropped.
#[derive(Debug)]
pub(super) struct TempScript {
    path: PathBuf,
    directory: PathBuf,
}

impl TempScript {
    /// Writes `source` to this instance's private process directory.
    ///
    /// The order is deliberate, and it is the same order `storage` uses: create
    /// an **empty** file, build the guard, restrict it, and only then write the
    /// script. A script that is world-readable for even one syscall has already
    /// leaked, and an error after creation must not leave the file behind — the
    /// guard removes it on drop.
    pub(super) fn write(
        platform: &dyn Platform,
        id: &SessionId,
        source: &str,
    ) -> Result<Self, AppError> {
        Self::write_as(platform, id, "js", source)
    }

    /// Writes a file beside the hook, named `<prefix><id>.<suffix>`.
    ///
    /// One suffix per role keeps the files distinguishable on disk, and
    /// `create_new` still refuses a name this process did not choose: two
    /// sessions never share a file, whatever their ids look like.
    pub(super) fn write_as(
        platform: &dyn Platform,
        id: &SessionId,
        suffix: &str,
        source: &str,
    ) -> Result<Self, AppError> {
        let directory = process_dir(platform)?;

        fs::create_dir_all(&directory)
            .map_err(|error| failed("create the script directory", &error))?;

        let path = directory.join(format!("{HOOK_PREFIX}{}.{suffix}", file_stem(id.as_str())));

        // `create_new` refuses an existing file: a name this process did not
        // choose is never overwritten, whatever left it there.
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|error| failed("create the temporary hook script", &error))?;

        let script = Self { path, directory };

        platform.set_private_file_permissions(script.path())?;

        file.write_all(source.as_bytes())
            .and_then(|()| file.flush())
            .map_err(|error| failed("write the temporary hook script", &error))?;

        Ok(script)
    }

    /// Where the CLI reads the script from.
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the script, then its directory when that is now empty.
    pub(super) fn remove(&self) {
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            // Already removed, possibly by an earlier stop or by expiry.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return,
        }

        // `remove_dir` refuses a non-empty directory, which is exactly the guard
        // wanted here: a concurrent session's script keeps the directory alive.
        let _ = fs::remove_dir(&self.directory);
    }
}

impl Drop for TempScript {
    fn drop(&mut self) {
        self.remove();
    }
}

/// The temp root this application owns on this host.
fn base_dir(platform: &dyn Platform) -> Result<PathBuf, AppError> {
    platform.temp_dir()
}

/// The directory this process writes its hook scripts into.
fn process_dir(platform: &dyn Platform) -> Result<PathBuf, AppError> {
    Ok(base_dir(platform)?.join(format!("{PROCESS_PREFIX}{}", std::process::id())))
}

/// Turns a session id into a file-name-safe stem.
///
/// The ids this engine generates are already safe, but a caller may construct one
/// from a string; an id must never be able to name a path outside its directory.
fn file_stem(id: &str) -> String {
    let stem: String = id
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '_'
            }
        })
        .collect();

    if stem.is_empty() {
        "session".to_owned()
    } else {
        stem
    }
}

/// Removes hook scripts older than `max_age` and returns how many it deleted.
///
/// A file whose modification time cannot be read is left alone: deleting on a
/// guess would be worse than keeping a stale script for one more run.
pub(super) fn prune_stale_scripts(
    platform: &dyn Platform,
    now: SystemTime,
    max_age: Duration,
) -> usize {
    let Ok(base) = base_dir(platform) else {
        return 0;
    };
    let Ok(entries) = fs::read_dir(&base) else {
        return 0;
    };
    let cutoff = now.checked_sub(max_age).unwrap_or(SystemTime::UNIX_EPOCH);

    // v1.0.8 and older wrote hooks directly into the temp root.
    let mut removed = prune_hooks_in(&base, cutoff);

    for entry in entries.flatten() {
        let is_process_dir = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(PROCESS_PREFIX));

        if !is_process_dir || !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            continue;
        }

        removed += prune_hooks_in(&entry.path(), cutoff);
        // Succeeds only when nothing is left to keep.
        let _ = fs::remove_dir(entry.path());
    }

    removed
}

/// Deletes expired hooks inside one directory.
fn prune_hooks_in(directory: &Path, cutoff: SystemTime) -> usize {
    let Ok(entries) = fs::read_dir(directory) else {
        return 0;
    };

    let mut removed = 0;

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };

        if !name.starts_with(HOOK_PREFIX)
            || !HOOK_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
        {
            continue;
        }

        let Ok(modified) = entry.metadata().and_then(|metadata| metadata.modified()) else {
            continue;
        };

        if modified < cutoff && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }

    removed
}

/// A filesystem failure while materialising a script.
fn failed(action: &str, error: &std::io::Error) -> AppError {
    AppError::new(
        ErrorCode::StorageIo,
        format!("Could not {action}: the session cannot start"),
    )
    .with_detail(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake::FakePlatform;

    fn hook_dir(platform: &FakePlatform) -> PathBuf {
        platform
            .temp_dir()
            .expect("temp dir")
            .join(format!("{PROCESS_PREFIX}{}", std::process::id()))
    }

    fn age(path: &Path, by: Duration) {
        let file = fs::File::options()
            .write(true)
            .open(path)
            .expect("the file opens");
        file.set_modified(SystemTime::now() - by)
            .expect("the modification time is set");
    }

    #[test]
    fn a_script_is_written_privately_under_the_process_directory_and_removed() {
        let platform = FakePlatform::new();
        let script = TempScript::write(&platform, &SessionId::from("s-1"), "console.log('hi');")
            .expect("the script is written");

        assert_eq!(
            script.path(),
            hook_dir(&platform).join("hook-s-1.js"),
            "the script must live under <temp>/frida-gui-helper/process-<pid>/hook-<id>.js"
        );
        assert_eq!(
            fs::read_to_string(script.path()).expect("the script is readable"),
            "console.log('hi');"
        );
        let directory = script.path().parent().expect("parent").to_path_buf();
        script.remove();
        assert!(!script.path().exists());
        assert!(
            !directory.exists(),
            "the empty per-process directory is removed with its last script"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_script_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let platform = FakePlatform::new();
        let script = TempScript::write(&platform, &SessionId::from("s-2"), "attach(1);")
            .expect("the script is written");

        let mode = fs::metadata(script.path())
            .expect("the script exists")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(mode, 0o600, "a hook script must not be world readable");
    }

    #[test]
    fn an_id_that_looks_like_a_path_cannot_escape_the_directory() {
        let platform = FakePlatform::new();
        let script = TempScript::write(&platform, &SessionId::from("../../etc/passwd"), "x")
            .expect("the script is written");

        assert_eq!(
            script.path().parent().expect("parent"),
            hook_dir(&platform),
            "the script stays inside the process directory"
        );
    }

    #[test]
    fn a_permission_failure_leaves_no_script_and_no_directory() {
        let platform = FakePlatform::new();
        platform.refuse_private_permissions();

        let error = TempScript::write(&platform, &SessionId::from("s-4"), "attach(1);")
            .expect_err("an unrestrictable script is refused");

        assert_eq!(error.code, ErrorCode::StorageIo);
        assert!(
            !hook_dir(&platform).exists(),
            "a script that could not be made private is removed with its directory"
        );
    }

    #[test]
    fn dropping_the_script_removes_it_without_an_explicit_call() {
        let platform = FakePlatform::new();
        let path = {
            let script = TempScript::write(&platform, &SessionId::from("s-3"), "x")
                .expect("the script is written");
            script.path().to_path_buf()
        };

        assert!(!path.exists(), "drop must be the last-resort cleanup");
    }

    #[test]
    fn pruning_removes_only_expired_hooks_and_keeps_everything_else() {
        let platform = FakePlatform::new();
        let base = platform.temp_dir().expect("temp dir");
        let directory = hook_dir(&platform);
        fs::create_dir_all(&directory).expect("the process directory is created");

        let expired = directory.join("hook-old.js");
        let fresh = directory.join("hook-new.js");
        let unrelated = directory.join("keep.txt");
        let legacy = base.join("hook-legacy.js");

        for path in [&expired, &fresh, &unrelated, &legacy] {
            fs::write(path, "secret").expect("the fixture is written");
        }
        age(&expired, Duration::from_secs(8 * 24 * 60 * 60));
        age(&legacy, Duration::from_secs(8 * 24 * 60 * 60));

        let removed = prune_stale_scripts(&platform, SystemTime::now(), STALE_AFTER);

        assert_eq!(removed, 2, "only the two expired hooks are deleted");
        assert!(!expired.exists());
        assert!(!legacy.exists());
        for path in [&fresh, &unrelated] {
            assert!(path.exists(), "{} must survive pruning", path.display());
        }
    }

    #[test]
    fn pruning_keeps_an_empty_process_directory_for_a_live_run() {
        let platform = FakePlatform::new();
        let directory = hook_dir(&platform);
        fs::create_dir_all(&directory).expect("the process directory is created");
        let fresh = directory.join("hook-live.js");
        fs::write(&fresh, "secret").expect("the fixture is written");

        prune_stale_scripts(&platform, SystemTime::now(), STALE_AFTER);

        assert!(directory.exists(), "a live script keeps its directory");
        assert!(fresh.exists());
    }

    #[test]
    fn pruning_a_missing_temp_root_is_not_an_error() {
        let platform = FakePlatform::new();
        fs::remove_dir_all(platform.temp_dir().expect("temp dir"))
            .expect("the temp root is removed");

        assert_eq!(
            prune_stale_scripts(&platform, SystemTime::now(), STALE_AFTER),
            0
        );
    }
}
