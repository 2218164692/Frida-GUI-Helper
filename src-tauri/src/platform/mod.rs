//! The platform seam: every child process, path, and filesystem permission the
//! application touches goes through [`Platform`] (docs/ARCHITECTURE.md §4.1).
//!
//! Two real adapters — [`windows::WindowsPlatform`] and
//! [`unix::UnixPlatform`] — mean this is a seam, not a hypothetical abstraction.
//! Core modules take `&dyn Platform`, so no `cfg!(windows)` and no process
//! spawning rule can leak past this directory, and tests run against
//! [`fake::FakePlatform`] with isolated directories and a controlled PATH.

use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;

use crate::error::AppError;

#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

pub mod fake;

/// Directory this application owns under every per-user root.
pub const APP_DIR_NAME: &str = "frida-gui-helper";

/// The OS differences every core module is written against.
///
/// The interface is deliberately narrow: a path, an environment variable, a
/// process, and one filesystem permission. Anything wider would move OS policy
/// back into callers, which is exactly what this seam exists to prevent.
pub trait Platform: Send + Sync {
    /// Per-user cache root for downloaded artifacts and server binaries.
    ///
    /// The directory is not created here: storage decides when to write.
    fn cache_dir(&self) -> Result<PathBuf, AppError>;

    /// Per-user configuration root for settings, profiles, and scripts.
    fn config_dir(&self) -> Result<PathBuf, AppError>;

    /// Scratch space for materialised session scripts.
    fn temp_dir(&self) -> Result<PathBuf, AppError>;

    /// The user's home directory, used for `~` display and redaction.
    fn home_dir(&self) -> Result<PathBuf, AppError>;

    /// Reads one environment variable, treating blank values as unset.
    fn env_var(&self, key: &str) -> Option<String>;

    /// First executable match on `PATH`, with per-OS suffix rules.
    ///
    /// `exe` is a bare name; an explicit override path is validated by the
    /// caller because it must not fall through to the ladder.
    fn find_on_path(&self, exe: &str) -> Option<PathBuf>;

    /// Candidate file names for `exe` on this host, most likely first.
    ///
    /// The resolver needs the names without the executable test when it looks
    /// inside a freshly extracted archive, whose files are not executable yet.
    fn candidate_names(&self, exe: &str) -> Vec<String>;

    /// First executable match for `exe` in `directories`, in order.
    ///
    /// Same suffix and executable rules as [`Platform::find_on_path`], applied
    /// to the explicit directories a virtual environment, a conda prefix, a
    /// pipx installation, or a managed install names.
    fn find_in(&self, directories: &[PathBuf], exe: &str) -> Option<PathBuf>;

    /// Whether `path` is an executable file on this host.
    ///
    /// Windows has no executable bit, so any regular file qualifies; Unix
    /// requires at least one execute bit. A custom override that fails this
    /// test is a hard error, never a fall-through.
    fn is_executable(&self, path: &Path) -> bool;

    /// Directory names an interpreter environment keeps its executables in,
    /// most specific first.
    ///
    /// A `virtualenv` uses `Scripts` on Windows and `bin` elsewhere; conda adds
    /// `Library/bin`; both may carry the other layout, so the resolver tries all
    /// of them in this order.
    fn environment_bin_dirs(&self) -> &'static [&'static str];

    /// Builds a child process that never shows a console window.
    ///
    /// Callers add arguments and spawn; they never set creation flags, group
    /// ids, or window hints themselves.
    fn command(&self, program: &Path) -> Command;

    /// Stops a child and every process it started.
    ///
    /// Idempotent: a child that already exited is not an error.
    fn terminate_tree(&self, child: &mut Child) -> Result<(), AppError>;

    /// Shows `path` in the system file manager.
    fn reveal(&self, path: &Path) -> Result<(), AppError>;

    /// Opens `url` in the user's default browser.
    ///
    /// The adapter never reinterprets the URL: it is handed to the host as one
    /// argument, so `&`, `^`, and `;` inside it stay data and can never become a
    /// shell operator. Deciding *whether* a URL may be opened is the caller's
    /// job, because only the caller knows the allowlist.
    fn open_url(&self, url: &str) -> Result<(), AppError>;

    /// Starts a downloaded installer with its own user interface.
    ///
    /// `path` must already exist; the caller verifies the download before it
    /// gets here. Only Windows runs a downloaded `.exe` this way, so the other
    /// adapters report the limitation rather than pretending the install began.
    fn launch_installer(&self, path: &Path) -> Result<(), AppError>;

    /// Restricts a file to its owner. A no-op where the OS already does it.
    fn set_private_file_permissions(&self, path: &Path) -> Result<(), AppError>;

    /// Makes an extracted artifact runnable: execute bits on Unix, a no-op on
    /// Windows, where the file-name suffix decides.
    fn make_executable(&self, path: &Path) -> Result<(), AppError>;
}

/// The adapter for the host this binary was built for.
#[must_use]
pub fn native() -> &'static dyn Platform {
    &NATIVE
}

/// The host adapter as a handle the shell can own.
///
/// [`native`] hands out a borrowed singleton, which is right for a core module
/// that only reads it. The Tauri shell stores every collaborator in state, so it
/// needs an `Arc`; this is the one place that conversion happens.
#[must_use]
pub fn native_shared() -> Arc<dyn Platform> {
    Arc::new(NATIVE)
}

#[cfg(windows)]
const NATIVE: windows::WindowsPlatform = windows::WindowsPlatform;

#[cfg(unix)]
const NATIVE: unix::UnixPlatform = unix::UnixPlatform;

/// Joins the application directory onto a per-user root the OS may not define.
pub(crate) fn app_dir(base: Option<PathBuf>, label: &str) -> Result<PathBuf, AppError> {
    base.map(|root| root.join(APP_DIR_NAME)).ok_or_else(|| {
        AppError::internal(format!("This system does not report a {label} directory"))
    })
}

/// The directory to open for `path`.
///
/// A directory opens itself; a file opens its parent, falling back to the path
/// itself when it has no parent (a bare root-level name). Sharing this keeps
/// `reveal` identical on every adapter.
///
/// macOS is the one target where no library path calls it: Finder's `open -R`
/// reveals a file and a directory alike, so only the macOS tests use it. The
/// attribute keeps `cargo clippy --all-targets -- -D warnings` green there.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn reveal_directory(path: &Path) -> &Path {
    if path.is_dir() {
        return path;
    }

    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(path)
}

/// Scans directories for the first candidate that looks executable.
///
/// The OS supplies both the candidate names and the executable test, so this
/// loop stays identical on every platform and is tested through the adapters.
pub(crate) fn find_in_directories(
    directories: impl IntoIterator<Item = PathBuf>,
    candidates: &[String],
    is_executable: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    for directory in directories {
        for candidate in candidates {
            let path = directory.join(candidate);
            if is_executable(&path) {
                return Some(path);
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use fake::FakePlatform;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    /// Program and arguments for a child that lives far longer than the test.
    #[cfg(windows)]
    fn long_running() -> (&'static str, &'static [&'static str]) {
        ("cmd.exe", &["/C", "ping", "-n", "30", "127.0.0.1"])
    }

    #[cfg(unix)]
    fn long_running() -> (&'static str, &'static [&'static str]) {
        ("sh", &["-c", "sleep 30"])
    }

    /// Program and arguments for a child that exits immediately.
    #[cfg(windows)]
    fn short_lived() -> (&'static str, &'static [&'static str]) {
        ("cmd.exe", &["/C", "exit", "0"])
    }

    #[cfg(unix)]
    fn short_lived() -> (&'static str, &'static [&'static str]) {
        ("sh", &["-c", "exit 0"])
    }

    /// Program and arguments that print one line on standard output.
    #[cfg(windows)]
    fn echoing() -> (&'static str, &'static [&'static str]) {
        ("cmd.exe", &["/C", "echo hooked"])
    }

    #[cfg(unix)]
    fn echoing() -> (&'static str, &'static [&'static str]) {
        ("sh", &["-c", "echo hooked"])
    }

    /// A host executable that must resolve from PATH in any environment.
    #[cfg(windows)]
    fn host_shell() -> &'static str {
        "cmd"
    }

    #[cfg(unix)]
    fn host_shell() -> &'static str {
        "sh"
    }

    /// Whether `pid` still exists, asked of the OS rather than of our handles.
    #[cfg(windows)]
    fn process_exists(pid: u32) -> bool {
        let filter = format!("PID eq {pid}");
        let output = Command::new("tasklist")
            .args(["/FI", &filter, "/NH", "/FO", "CSV"])
            .output();

        match output {
            Ok(output) => String::from_utf8_lossy(&output.stdout).contains(&format!(",\"{pid}\",")),
            Err(_) => false,
        }
    }

    #[cfg(unix)]
    fn process_exists(pid: u32) -> bool {
        // SAFETY: signal 0 performs the existence check without delivering one.
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }

    /// Whether any process currently runs under `image` (Windows only).
    #[cfg(windows)]
    fn image_running(image: &str) -> bool {
        let filter = format!("IMAGENAME eq {image}");
        let output = Command::new("tasklist")
            .args(["/FI", &filter, "/NH", "/FO", "CSV"])
            .output();

        match output {
            Ok(output) => String::from_utf8_lossy(&output.stdout)
                .to_lowercase()
                .contains(&image.to_lowercase()),
            Err(_) => false,
        }
    }

    fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if condition() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        condition()
    }

    fn wait_until_gone(pid: u32) -> bool {
        wait_until(|| !process_exists(pid))
    }

    #[test]
    fn fake_platforms_do_not_share_a_directory_tree() {
        fn assert_isolated(platform: &FakePlatform) {
            let directories = [
                platform.cache_dir().expect("cache dir"),
                platform.config_dir().expect("config dir"),
                platform.temp_dir().expect("temp dir"),
                platform.home_dir().expect("home dir"),
            ];

            for directory in directories {
                assert!(
                    directory.is_dir(),
                    "{} is not a directory",
                    directory.display()
                );
                assert!(
                    directory.starts_with(platform.root()),
                    "{} escapes the isolated root",
                    directory.display()
                );
            }
        }

        let first = FakePlatform::new();
        let second = FakePlatform::new();

        assert_ne!(first.root(), second.root());
        assert_ne!(
            first.cache_dir().expect("cache dir"),
            second.cache_dir().expect("cache dir")
        );

        assert_isolated(&first);
        assert_isolated(&second);
    }

    #[test]
    fn fake_platform_env_and_path_never_touch_the_process_environment() {
        let platform = FakePlatform::new();
        platform.set_env("FRIDA_GUI_PLATFORM_SEAM_TEST", "1");

        assert_eq!(
            platform.env_var("FRIDA_GUI_PLATFORM_SEAM_TEST").as_deref(),
            Some("1")
        );
        assert!(
            std::env::var("FRIDA_GUI_PLATFORM_SEAM_TEST").is_err(),
            "the fake must not mutate the process environment"
        );

        let bin = platform.write_executable("bin", "adb");
        platform.set_path([bin.parent().expect("bin directory")]);

        assert_eq!(platform.find_on_path("adb"), Some(bin.clone()));
        assert_eq!(platform.find_on_path("frida"), None);
        assert!(
            platform.env_var("PATH").is_some(),
            "the fake still reports its own PATH"
        );
    }

    #[test]
    fn find_on_path_resolves_the_os_suffixed_name() {
        let platform = FakePlatform::new();
        let written = platform.write_executable("tools", "adb");

        platform.set_path([written.parent().expect("tools directory")]);

        assert_eq!(platform.find_on_path("adb"), Some(written.clone()));

        #[cfg(windows)]
        assert_eq!(platform.find_on_path("adb.exe"), Some(written));
    }

    #[test]
    fn the_fake_records_opened_urls_and_launched_installers() {
        let platform = FakePlatform::new();
        let installer = platform.write_file("cache/updates/helper-setup.exe", "stub");

        platform
            .open_url("https://github.com/2218164692/Frida-GUI-Helper")
            .expect("the fake opens a URL");
        platform
            .launch_installer(&installer)
            .expect("the fake launches an installer");

        assert_eq!(
            platform.opened_urls(),
            ["https://github.com/2218164692/Frida-GUI-Helper"]
        );
        assert_eq!(platform.launched_installers(), [installer]);
    }

    #[test]
    fn reveal_opens_a_directory_itself_and_a_files_parent() {
        let platform = FakePlatform::new();
        let directory = platform.root().join("scripts");
        let file = platform.write_file("scripts/hook.js", "console.log('hi');");

        assert_eq!(reveal_directory(&directory), directory);
        assert_eq!(reveal_directory(&file), directory);
    }

    #[test]
    fn the_fake_terminates_a_real_child_and_records_the_pid() {
        let platform = FakePlatform::new();
        let (program, args) = long_running();

        let mut child = platform
            .command(Path::new(program))
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the long-running child spawns");
        let pid = child.id();

        platform
            .terminate_tree(&mut child)
            .expect("tree termination");

        assert_eq!(platform.terminated_pids(), [pid]);
        assert!(
            wait_until_gone(pid),
            "the fake must really kill the child, not just record the call"
        );
        // Idempotent: a reaped child is not an error and is not signalled again.
        platform
            .terminate_tree(&mut child)
            .expect("termination stays idempotent");
    }

    /// The fake must stop a session's whole tree, not just its parent: a
    /// lifecycle test that passes while a grandchild keeps running is worthless.
    #[cfg(windows)]
    #[test]
    fn the_fake_terminates_grandchildren_as_well() {
        let platform = FakePlatform::new();
        // A uniquely named copy of cmd.exe, so "is the grandchild gone?" is
        // answered by image name without matching unrelated processes. The copy
        // is the grandchild because the fake spawns it through a shell, and a
        // renamed cmd.exe keeps working, which a renamed ping.exe does not.
        let image = format!("fg-helper-tree-probe-{}.exe", std::process::id());
        let leaf = platform.root().join(&image);
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        std::fs::copy(
            Path::new(&system_root).join("System32").join("cmd.exe"),
            &leaf,
        )
        .expect("a copy of cmd.exe for the tree probe");

        let mut child = platform
            .command(Path::new("cmd.exe"))
            .current_dir(platform.root())
            .arg("/C")
            .arg(format!(".\\{image}"))
            .args(["/C", "ping", "-n", "20", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the tree probe spawns");
        let pid = child.id();

        assert!(
            wait_until(|| image_running(&image)),
            "the grandchild should be running before termination"
        );

        platform
            .terminate_tree(&mut child)
            .expect("tree termination");

        assert_eq!(platform.terminated_pids(), [pid]);
        assert!(
            wait_until(|| !image_running(&image)),
            "grandchild {image} survived termination: the fake only killed the parent"
        );
        assert!(wait_until_gone(pid));
    }

    #[test]
    fn find_on_path_finds_a_real_host_executable() {
        let found = native().find_on_path(host_shell());

        assert!(found.is_some(), "{} must resolve from PATH", host_shell());
        assert!(found.expect("path").is_absolute());
    }

    #[test]
    fn native_temp_dir_is_absolute_and_exists() {
        let temp = native().temp_dir().expect("temp dir");

        assert!(temp.is_absolute());
        assert!(temp.parent().is_some_and(|parent| parent.is_dir()));
    }

    #[test]
    fn terminating_a_real_child_leaves_no_orphan_behind() {
        let platform = native();
        let (program, args) = long_running();

        let mut child = platform
            .command(Path::new(program))
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the long-running child spawns");
        let pid = child.id();
        assert!(process_exists(pid), "the child should be running");

        platform
            .terminate_tree(&mut child)
            .expect("tree termination");

        let status = child.wait().expect("the child is reaped");
        assert!(
            !status.success(),
            "a terminated child must not report success: {status:?}"
        );
        assert!(
            wait_until_gone(pid),
            "pid {pid} is still running after termination"
        );
    }

    #[test]
    fn terminating_an_already_exited_child_is_not_an_error() {
        let platform = native();
        let (program, args) = short_lived();

        let mut child = platform
            .command(Path::new(program))
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the short-lived child spawns");
        child.wait().expect("the child exits");

        platform
            .terminate_tree(&mut child)
            .expect("termination is idempotent");
    }

    #[tokio::test]
    async fn a_platform_command_can_be_driven_by_the_async_engine() {
        let platform = FakePlatform::new();
        let (program, args) = echoing();
        let mut command = tokio::process::Command::from(platform.command(Path::new(program)));
        command.args(args);

        let output = command.output().await.expect("the echo command runs");

        assert!(output.status.success());
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "hooked",
            "the platform command must survive the conversion into tokio"
        );
    }
}
