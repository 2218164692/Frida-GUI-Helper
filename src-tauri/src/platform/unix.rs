//! Unix adapter (Linux and macOS).
//!
//! Frida's CLI forks helpers just as it does on Windows, so every child is
//! spawned as the leader of its own process group and terminated with
//! `kill(-pgid, SIGKILL)`: signalling the leader alone would orphan the helpers.
//! Scripts materialised for a session are written `0o600`, and PATH lookups check
//! the executable bit rather than mere existence.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use super::{app_dir, find_in_directories, Platform};
use crate::error::{AppError, ErrorCode};

/// Mode a session script is written with: owner read/write only.
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Mode an executable fixture needs before PATH resolution accepts it.
const EXECUTABLE_BITS: u32 = 0o111;

/// The Unix platform adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnixPlatform;

impl Platform for UnixPlatform {
    fn cache_dir(&self) -> Result<PathBuf, AppError> {
        app_dir(dirs::cache_dir(), "cache")
    }

    fn config_dir(&self) -> Result<PathBuf, AppError> {
        app_dir(dirs::config_dir(), "configuration")
    }

    fn temp_dir(&self) -> Result<PathBuf, AppError> {
        Ok(std::env::temp_dir().join(super::APP_DIR_NAME))
    }

    fn home_dir(&self) -> Result<PathBuf, AppError> {
        // The plain home directory, not an app folder: `~` display and
        // redaction need the prefix the user's paths actually start with.
        dirs::home_dir()
            .ok_or_else(|| AppError::internal("This system does not report a home directory"))
    }

    fn env_var(&self, key: &str) -> Option<String> {
        std::env::var(key)
            .ok()
            .filter(|value| !value.trim().is_empty())
    }

    fn find_on_path(&self, exe: &str) -> Option<PathBuf> {
        let path = self.env_var("PATH")?;
        let candidates = executable_names(exe);

        find_in_directories(
            std::env::split_paths(&path),
            &candidates,
            &is_executable_file,
        )
    }

    fn candidate_names(&self, exe: &str) -> Vec<String> {
        executable_names(exe)
    }

    fn find_in(&self, directories: &[PathBuf], exe: &str) -> Option<PathBuf> {
        let candidates = executable_names(exe);

        find_in_directories(
            directories.iter().cloned(),
            &candidates,
            &is_executable_file,
        )
    }

    fn is_executable(&self, path: &Path) -> bool {
        is_executable_file(path)
    }

    fn environment_bin_dirs(&self) -> &'static [&'static str] {
        // `bin` first because a Unix virtualenv, conda prefix, and pipx install
        // all use it; `Library/bin` and `Scripts` cover conda and a Windows
        // environment shared through a mounted volume.
        &["bin", "Library/bin", "Scripts"]
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        // Own process group: `terminate_tree` can then signal the whole tree.
        command.process_group(0);
        command
    }

    fn terminate_tree(&self, child: &mut Child) -> Result<(), AppError> {
        // Signalling an already-exited child is not just pointless: pids are
        // recycled, so `kill(-pid)` could hit an unrelated process group. A
        // reaped child is exactly the state the caller asked for.
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Ok(());
        }

        // A non-positive pid would signal every process the user may signal
        // (pid 0 targets the caller's own group, and `-1` targets everything).
        let pid = i32::try_from(child.id())
            .ok()
            .filter(|pid| *pid > 0)
            .ok_or_else(|| {
                AppError::internal("Could not stop the child process")
                    .with_detail(format!("refusing to signal the pid {}", child.id()))
            })?;

        // SAFETY: `pid` is a positive pid this adapter spawned as a group
        // leader, and SIGKILL cannot be blocked by the child.
        let group_signalled = unsafe { libc::kill(-pid, libc::SIGKILL) } == 0;
        let directly_killed = child.kill().is_ok();

        if group_signalled || directly_killed {
            // Reap so no zombie or handle is left behind.
            let _ = child.wait();
            return Ok(());
        }

        // Nothing could be signalled; the child may have exited in between.
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Ok(());
        }

        Err(
            AppError::internal("Could not stop the child process").with_detail(format!(
                "pid {pid}: the process group no longer accepts signals"
            )),
        )
    }

    fn reveal(&self, path: &Path) -> Result<(), AppError> {
        #[cfg(target_os = "macos")]
        {
            let mut command = self.command(Path::new("open"));
            command.arg("-R").arg(path);
            spawn_detached(&mut command, "Finder")
        }

        #[cfg(not(target_os = "macos"))]
        {
            // A directory opens itself; a file opens its containing folder. The
            // helper is named through `super::` so macOS, where Finder's `-R`
            // handles both cases, never has an unused import to trip over.
            let mut command = self.command(Path::new("xdg-open"));
            command.arg(super::reveal_directory(path));
            spawn_detached(&mut command, "the file manager")
        }
    }

    fn set_private_file_permissions(&self, path: &Path) -> Result<(), AppError> {
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_mode(PRIVATE_FILE_MODE);
        std::fs::set_permissions(path, permissions)?;
        Ok(())
    }

    fn open_url(&self, url: &str) -> Result<(), AppError> {
        let mut command = self.url_command(url);
        spawn_detached(&mut command, "the browser")
    }

    fn launch_installer(&self, _path: &Path) -> Result<(), AppError> {
        // There is no single installer entry point here: a `.dmg`, an AppImage,
        // and a distro package all need a decision this seam cannot make, and
        // running an arbitrary download would be worse than asking the user.
        Err(AppError::new(
            ErrorCode::Internal,
            "Automatic installer launch is only supported on Windows; download the release manually.",
        ))
    }

    fn make_executable(&self, path: &Path) -> Result<(), AppError> {
        let mut permissions = std::fs::metadata(path)?.permissions();
        permissions.set_mode(permissions.mode() | 0o755);
        std::fs::set_permissions(path, permissions)?;
        Ok(())
    }
}

/// Runs a detached UI helper without waiting for it to finish.
fn spawn_detached(command: &mut Command, what: &str) -> Result<(), AppError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_child| ())
        .map_err(|error| {
            AppError::internal(format!("Could not open {what}")).with_detail(error.to_string())
        })
}

impl UnixPlatform {
    /// The browser launch command for `url`: `open` on macOS, `xdg-open`
    /// elsewhere.
    ///
    /// Both take the URL as one argument and never parse it as a shell command
    /// line, which is why `reveal` and this share the detached spawn helper.
    fn url_command(&self, url: &str) -> Command {
        #[cfg(target_os = "macos")]
        let program = "open";
        #[cfg(not(target_os = "macos"))]
        let program = "xdg-open";

        let mut command = self.command(Path::new(program));
        command.arg(url);
        command
    }
}

/// Candidate file names for `exe` on Unix: the bare name, no suffix.
pub(crate) fn executable_names(exe: &str) -> Vec<String> {
    vec![exe.to_owned()]
}

/// True when `path` is a file with at least one execute bit set.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_file() && metadata.permissions().mode() & EXECUTABLE_BITS != 0,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake::FakePlatform;
    // Explicit, because these tests only compile on Unix hosts and must not rely
    // on glob re-export resolution.
    use crate::platform::{find_in_directories, reveal_directory};

    #[test]
    fn session_scripts_are_written_owner_only() {
        let fake = FakePlatform::new();
        let script = fake.write_file("tmp/hook.js", "console.log('hi');");

        UnixPlatform
            .set_private_file_permissions(&script)
            .expect("permissions are applied");

        let mode = std::fs::metadata(&script)
            .expect("the script exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, PRIVATE_FILE_MODE);
    }

    #[test]
    fn path_resolution_requires_the_executable_bit() {
        let fake = FakePlatform::new();
        let plain = fake.write_file("bin/adb", "#!/bin/sh\nexit 0\n");
        let directory = plain.parent().expect("bin directory");

        assert!(
            !is_executable_file(&plain),
            "a file without an execute bit is not an executable"
        );
        assert_eq!(
            find_in_directories(
                [directory.to_path_buf()],
                &executable_names("adb"),
                &is_executable_file
            ),
            None
        );

        let executable = fake.write_executable("bin", "adb");
        assert_eq!(
            find_in_directories(
                [directory.to_path_buf()],
                &executable_names("adb"),
                &is_executable_file
            ),
            Some(executable)
        );
    }

    #[test]
    fn executable_names_have_no_suffix() {
        assert_eq!(executable_names("adb"), ["adb"]);
        assert_eq!(executable_names("adb.exe"), ["adb.exe"]);
    }

    #[test]
    fn terminating_an_already_exited_child_returns_at_once() {
        let mut child = UnixPlatform
            .command(Path::new("sh"))
            .args(["-c", "exit 0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the short-lived child spawns");
        child.wait().expect("the child exits");

        // No SIGKILL to a pid the OS may already have recycled.
        UnixPlatform
            .terminate_tree(&mut child)
            .expect("termination is idempotent");
    }

    #[test]
    fn a_url_is_handed_to_the_desktop_opener_as_one_argument() {
        let mut command = UnixPlatform.url_command("https://linux.do/t/topic/1?a=1&b=2");

        let expected = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        assert_eq!(command.get_program(), expected);
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["https://linux.do/t/topic/1?a=1&b=2"],
            "the URL stays one argument, never a shell word list"
        );
    }

    #[test]
    fn launching_an_installer_reports_the_platform_limitation() {
        let fake = FakePlatform::new();
        let installer = fake.write_file("cache/updates/helper-setup.exe", "stub");

        let error = UnixPlatform
            .launch_installer(&installer)
            .expect_err("no Unix adapter can run a Windows installer");

        assert_eq!(error.code, ErrorCode::Internal);
        assert!(
            error.message.contains("Windows"),
            "{} must say where the feature exists",
            error.message
        );
    }

    #[test]
    fn reveal_targets_a_directory_itself_and_a_files_folder() {
        let fake = FakePlatform::new();
        let directory = fake.root().join("scripts");
        let file = fake.write_file("scripts/hook.js", "console.log('hi');");

        assert_eq!(reveal_directory(&directory), directory);
        assert_eq!(reveal_directory(&file), directory);
    }

    #[test]
    fn terminating_a_real_child_leaves_no_orphan_behind() {
        let mut child = UnixPlatform
            .command(Path::new("sh"))
            .args(["-c", "sleep 30"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the long-running child spawns");
        let pid = child.id();

        UnixPlatform
            .terminate_tree(&mut child)
            .expect("tree termination");

        child.wait().expect("the child is reaped");
        // SAFETY: signal 0 only checks for the process; nothing is delivered.
        let still_running = unsafe { libc::kill(pid as i32, 0) } == 0;
        assert!(!still_running, "pid {pid} survived termination");
    }
}
