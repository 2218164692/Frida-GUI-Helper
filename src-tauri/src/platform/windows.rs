//! Windows adapter.
//!
//! Two Win32 behaviours live here and nowhere else: a child process is always
//! created with `CREATE_NO_WINDOW`, so no console window ever flashes over the
//! workbench, and termination goes through `taskkill /T`, because Frida's CLI
//! starts helper processes whose inherited pipes keep a session stuck if only
//! the parent is killed.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use super::{app_dir, find_in_directories, reveal_directory, Platform};
use crate::error::{AppError, ErrorCode};

/// `CREATE_NO_WINDOW`: the child runs with no console window at all.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// The Windows platform adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsPlatform;

impl WindowsPlatform {
    /// Creation flags every child process this adapter builds carries.
    #[must_use]
    pub const fn creation_flags(self) -> u32 {
        CREATE_NO_WINDOW
    }
}

impl Platform for WindowsPlatform {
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
        // `Scripts` first because a Windows virtualenv only has that one, then
        // conda's `Library/bin`, then the Unix-style `bin` a conda or MSYS2
        // prefix may also carry.
        &["Scripts", "Library/bin", "bin"]
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        apply_creation_flags(&mut command);
        command
    }

    fn terminate_tree(&self, child: &mut Child) -> Result<(), AppError> {
        // Signalling an already-exited child is not just pointless: Windows
        // recycles pids, so `taskkill` could hit an unrelated process. A reaped
        // child is the state the caller asked for.
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Ok(());
        }

        let pid = child.id();

        if self.taskkill(pid).is_ok() {
            // Reap the process so no handle, pipe, or zombie is left behind.
            let _ = child.wait();
            return Ok(());
        }

        match child.kill() {
            Ok(()) => {
                let _ = child.wait();
                Ok(())
            }
            // The process may have exited between the lookup and the kill, which
            // is exactly the state the caller asked for.
            Err(error) => match child.try_wait() {
                Ok(Some(_)) => Ok(()),
                Ok(None) => Err(AppError::internal("Could not stop the child process")
                    .with_detail(format!(
                        "taskkill and kill both failed for pid {pid}: {error}"
                    ))),
                Err(wait_error) => Err(AppError::internal("Could not stop the child process")
                    .with_detail(format!(
                        "pid {pid}: kill failed ({error}), wait failed ({wait_error})"
                    ))),
            },
        }
    }

    fn reveal(&self, path: &Path) -> Result<(), AppError> {
        let mut command = self.command(Path::new("explorer.exe"));

        // `/select,` opens the parent folder with the file highlighted; a
        // directory opens itself, which `reveal_directory` defines once for
        // every adapter.
        if path.is_dir() {
            command.arg(reveal_directory(path));
        } else {
            command.arg(format!("/select,{}", path.display()));
        }

        spawn_detached(&mut command, "Windows Explorer")
    }

    fn open_url(&self, url: &str) -> Result<(), AppError> {
        let mut command = self.url_command(url);
        spawn_detached(&mut command, "the browser")
    }

    fn launch_installer(&self, path: &Path) -> Result<(), AppError> {
        if !path.is_file() {
            return Err(
                AppError::new(ErrorCode::StorageIo, "The downloaded installer is missing")
                    .with_detail(format!(
                        "{} is not a file",
                        path.file_name().map_or_else(
                            || "the installer".to_owned(),
                            |name| name.to_string_lossy().into_owned()
                        )
                    )),
            );
        }

        // The installer runs elevated on its own request; this process never
        // waits for it and never inspects its exit code, because the user may
        // keep the wizard open for minutes.
        let mut command = self.command(path);
        if let Some(directory) = path.parent() {
            command.current_dir(directory);
        }
        spawn_detached(&mut command, "the installer")
    }

    fn set_private_file_permissions(&self, _path: &Path) -> Result<(), AppError> {
        // Files under the per-user profile already inherit an owner-only ACL;
        // rewriting ACLs here would need a Win32 dependency for no gain.
        Ok(())
    }

    fn make_executable(&self, _path: &Path) -> Result<(), AppError> {
        // Windows decides runnability by file-name suffix, not by a mode bit.
        Ok(())
    }
}

impl WindowsPlatform {
    /// The browser launch command for `url`.
    ///
    /// `rundll32 url.dll,FileProtocolHandler` hands the URL straight to the
    /// registered protocol handler. `cmd /c start` would parse it as a command
    /// line instead, where `&` starts a second command.
    fn url_command(&self, url: &str) -> Command {
        let mut command = self.command(Path::new("rundll32.exe"));
        command.arg("url.dll,FileProtocolHandler").arg(url);
        command
    }

    /// Runs `taskkill /T /F`, hidden, and reports whether the tree was stopped.
    fn taskkill(&self, pid: u32) -> std::io::Result<()> {
        let status = self
            .command(Path::new("taskkill.exe"))
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;

        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!(
                "taskkill exited with {status}"
            )))
        }
    }
}

/// Candidate file names for `exe` on Windows: `.exe` first, then the bare name.
///
/// The `.exe` form comes first on purpose. Conda, venv, MSYS2, and Git Bash all
/// leave an extensionless Unix shim next to the real `tool.exe`; that shim is a
/// regular file, so a bare-name-first lookup would resolve to something
/// `CreateProcess` cannot run.
pub(crate) fn executable_names(exe: &str) -> Vec<String> {
    if exe.to_ascii_lowercase().ends_with(".exe") {
        return vec![exe.to_owned()];
    }

    vec![format!("{exe}.exe"), exe.to_owned()]
}

/// True when `path` is a file. Windows has no executable bit to check.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// Applies the console policy. The only place `creation_flags` is called.
fn apply_creation_flags(command: &mut Command) {
    use std::os::windows::process::CommandExt;

    command.creation_flags(CREATE_NO_WINDOW);
}

/// Spawns a detached UI helper without waiting for it to finish.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake::FakePlatform;

    #[test]
    fn child_processes_are_created_without_a_console_window() {
        assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);
        assert_eq!(
            WindowsPlatform.creation_flags() & CREATE_NO_WINDOW,
            CREATE_NO_WINDOW
        );
    }

    #[test]
    fn a_command_built_by_the_adapter_still_spawns_and_exits_cleanly() {
        let mut command = WindowsPlatform.command(Path::new("cmd.exe"));
        command.args(["/C", "exit", "0"]).stderr(Stdio::null());

        let status = command.status().expect("the child runs");

        assert!(status.success());
    }

    #[test]
    fn a_url_is_handed_to_the_protocol_handler_through_no_shell() {
        let command = WindowsPlatform.url_command("https://linux.do/t/topic/1?a=1&b=2");

        assert_eq!(command.get_program(), "rundll32.exe");
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "url.dll,FileProtocolHandler",
                "https://linux.do/t/topic/1?a=1&b=2"
            ]
        );
        assert_eq!(
            command.get_current_dir(),
            None,
            "the working directory must not be inherited from the workbench"
        );
    }

    #[test]
    fn launching_a_missing_installer_is_refused_before_any_process_starts() {
        let platform = FakePlatform::new();
        let missing = platform.root().join("cache/updates/gone-setup.exe");

        let error = WindowsPlatform
            .launch_installer(&missing)
            .expect_err("a missing installer is a failure");

        assert_eq!(error.code, ErrorCode::StorageIo);
        assert!(
            error.message.contains("missing"),
            "{} should explain the file is gone",
            error.message
        );
    }

    #[test]
    fn executable_names_prefer_the_exe_suffix_over_the_bare_name() {
        assert_eq!(executable_names("adb"), ["adb.exe", "adb"]);
        assert_eq!(executable_names("adb.exe"), ["adb.exe"]);
        assert_eq!(executable_names("ADB.EXE"), ["ADB.EXE"]);
        assert_eq!(executable_names("ADB"), ["ADB.exe", "ADB"]);
    }

    #[test]
    fn find_on_path_prefers_the_exe_suffix_over_an_extensionless_shim() {
        // Conda, venv, MSYS2, and Git Bash all leave an extensionless Unix shim
        // next to the real `.exe`; the shim is a file, so a bare-name-first
        // lookup would resolve to something CreateProcess cannot run.
        let platform = FakePlatform::new();
        let tools = platform.root().join("tools");
        std::fs::create_dir_all(&tools).expect("the tools directory");
        std::fs::write(
            tools.join("adb"),
            b"#!/bin/sh
exec adb.exe \"$@\"
",
        )
        .expect("the shim");
        std::fs::write(tools.join("adb.exe"), b"stub").expect("the real binary");
        platform.set_path([tools.as_path()]);

        assert_eq!(platform.find_on_path("adb"), Some(tools.join("adb.exe")));
    }

    #[test]
    fn terminating_a_reaped_child_returns_at_once() {
        let mut child = WindowsPlatform
            .command(Path::new("cmd.exe"))
            .args(["/C", "exit", "0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the child spawns");
        child.wait().expect("the child exits");

        // No taskkill against a pid the OS may already have recycled.
        WindowsPlatform
            .terminate_tree(&mut child)
            .expect("termination is idempotent");
    }

    #[test]
    fn find_on_path_skips_a_directory_that_merely_shares_the_name() {
        let platform = FakePlatform::new();
        let decoy = platform.root().join("decoy");
        std::fs::create_dir_all(decoy.join("adb.exe"))
            .expect("a decoy directory named like a binary");
        platform.set_path([decoy.as_path()]);

        assert_eq!(
            platform.find_on_path("adb"),
            None,
            "a directory is not a binary"
        );

        let real = platform.write_executable("tools", "adb");
        platform.set_path([decoy.as_path(), real.parent().expect("tools directory")]);

        assert_eq!(platform.find_on_path("adb"), Some(real));
    }
}
