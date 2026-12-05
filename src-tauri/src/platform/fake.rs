//! A [`Platform`] for tests: isolated directories, a controlled environment,
//! and a controlled PATH.
//!
//! It is compiled in every profile — not only `#[cfg(test)]` — so unit tests in
//! any module and later integration tests can reach the same adapter; nothing in
//! the shipped binary references it, so the linker drops it.
//!
//! Core-module tests must never depend on the developer's machine, and must
//! never mutate the real process environment (which is `unsafe` in a threaded
//! test binary and observable across parallel tests). This adapter owns its own
//! per-user roots under a throwaway directory, answers `env_var` from a map, and
//! resolves executables from an explicit PATH list — while still killing real
//! child processes, so lifecycle tests stay honest.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::error::AppError;

#[cfg(unix)]
use super::unix::{executable_names, is_executable_file};
#[cfg(windows)]
use super::windows::{executable_names, is_executable_file};

use super::{find_in_directories, Platform};

/// Distinguishes fake roots created inside one process.
static FAKE_ROOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Distinguishes scripted probe fixtures created inside one process.
static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// What a scripted fixture prints and how it exits.
///
/// A resolver probe runs the executable, so a fixture that claims a version has
/// to be runnable. A text file is runnable on Unix but not on Windows, so the
/// fake answers [`Platform::command`] for a registered stem with a host script
/// instead: the test stays identical on both hosts and no test process is ever
/// shaped by the developer's own `adb` install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeResponse {
    /// Prints the text on standard output and exits zero.
    Ok(String),
    /// Prints the text, then exits with `code`.
    Fail {
        /// Text printed before the non-zero exit.
        text: String,
        /// Exit code the probe observes.
        code: i32,
    },
    /// Never terminates before a test's deadline.
    Hang,
}

/// The per-user roots one fake exposes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeDirs {
    /// Where [`Platform::cache_dir`] points.
    pub cache: PathBuf,
    /// Where [`Platform::config_dir`] points.
    pub config: PathBuf,
    /// Where [`Platform::temp_dir`] points.
    pub temp: PathBuf,
    /// Where [`Platform::home_dir`] points.
    pub home: PathBuf,
}

/// A platform whose directories, environment, and PATH a test controls.
///
/// The root directory is created on construction and removed on drop, so a test
/// needs no cleanup and cannot leak files into the developer's profile.
#[derive(Debug)]
pub struct FakePlatform {
    root: PathBuf,
    dirs: FakeDirs,
    env: Mutex<BTreeMap<String, String>>,
    path_dirs: Mutex<Vec<PathBuf>>,
    terminated: Mutex<Vec<u32>>,
    revealed: Mutex<Vec<PathBuf>>,
    opened_urls: Mutex<Vec<String>>,
    launched_installers: Mutex<Vec<PathBuf>>,
    probes: Mutex<BTreeMap<String, PathBuf>>,
    commands: Mutex<Vec<PathBuf>>,
    refuse_private: AtomicBool,
}

impl FakePlatform {
    /// Creates a fake rooted in a fresh directory under the system temp root.
    #[must_use]
    pub fn new() -> Self {
        let unique = format!(
            "{}-{}",
            std::process::id(),
            FAKE_ROOT_SEQ.fetch_add(1, Ordering::Relaxed)
        );

        Self::at(std::env::temp_dir().join(format!("frida-gui-helper-fake-{unique}")))
    }

    /// Creates a fake rooted at `root`, creating the per-user directories.
    ///
    /// `root` is removed on drop, so pass a directory the test may destroy.
    #[must_use]
    pub fn at(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let dirs = FakeDirs {
            cache: root.join("cache"),
            config: root.join("config"),
            temp: root.join("temp"),
            home: root.join("home"),
        };

        for directory in [&dirs.cache, &dirs.config, &dirs.temp, &dirs.home] {
            fs::create_dir_all(directory).expect("the isolated directory tree is created");
        }

        Self {
            root,
            dirs,
            env: Mutex::new(BTreeMap::new()),
            path_dirs: Mutex::new(Vec::new()),
            terminated: Mutex::new(Vec::new()),
            revealed: Mutex::new(Vec::new()),
            opened_urls: Mutex::new(Vec::new()),
            launched_installers: Mutex::new(Vec::new()),
            probes: Mutex::new(BTreeMap::new()),
            commands: Mutex::new(Vec::new()),
            refuse_private: AtomicBool::new(false),
        }
    }

    /// The throwaway directory every other path lives under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The four per-user roots this fake exposes.
    #[must_use]
    pub fn dirs(&self) -> &FakeDirs {
        &self.dirs
    }

    /// Sets one variable in the fake environment.
    pub fn set_env(&self, key: &str, value: impl Into<String>) {
        self.env().insert(key.to_owned(), value.into());
    }

    /// Sets one variable and returns the fake, for fluent construction.
    #[must_use]
    pub fn with_env(self, key: &str, value: impl Into<String>) -> Self {
        self.set_env(key, value);
        self
    }

    /// Replaces the fake PATH and the directories [`Platform::find_on_path`]
    /// searches. Both stay in sync, so `env_var("PATH")` never lies.
    pub fn set_path<'a>(&self, directories: impl IntoIterator<Item = &'a Path>) {
        let directories: Vec<PathBuf> = directories.into_iter().map(Path::to_path_buf).collect();

        let joined = std::env::join_paths(&directories)
            .ok()
            .and_then(|joined| joined.into_string().ok())
            .unwrap_or_default();
        self.set_env("PATH", joined);
        *self.path() = directories;
    }

    /// Writes a file under the root, creating parent directories.
    #[must_use]
    pub fn write_file(&self, relative: &str, contents: &str) -> PathBuf {
        let path = self.root.join(relative);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("the fixture directory is created");
        }
        fs::write(&path, contents).expect("the fixture file is written");

        path
    }

    /// Writes a host-shaped executable fixture and returns its absolute path.
    ///
    /// On Windows the file gets the `.exe` suffix; on Unix it gets `0o755`, so a
    /// test never has to know which of the two it runs on.
    #[must_use]
    pub fn write_executable(&self, directory: &str, name: &str) -> PathBuf {
        let needs_suffix = cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe");
        let file_name = if needs_suffix {
            format!("{name}.exe")
        } else {
            name.to_owned()
        };

        let path = self.write_file(&format!("{directory}/{file_name}"), "#!/bin/sh\nexit 0\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mut permissions = fs::metadata(&path)
                .expect("the fixture exists")
                .permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&path, permissions).expect("the fixture becomes executable");
        }

        path
    }

    /// Every pid this fake was asked to terminate, in request order.
    #[must_use]
    pub fn terminated_pids(&self) -> Vec<u32> {
        self.lock(&self.terminated).clone()
    }

    /// Registers the answer a probe gets for every fixture whose file stem is
    /// `name` (`adb`, `frida`, `frida-ps`).
    ///
    /// Registering by stem — rather than by path — keeps a fixture written by
    /// [`FakePlatform::write_executable`] and an executable extracted from an
    /// archive behaving the same way, which is what lets a prepare test probe
    /// the artifact it just unpacked.
    pub fn set_probe(&self, name: &str, response: ProbeResponse) {
        let script = self.write_probe_script(name, &response);
        self.lock(&self.probes)
            .insert(name.to_ascii_lowercase(), script);
    }

    /// Registers `name` so [`Platform::command`] runs `body` with the caller's
    /// arguments, and returns the fixture path.
    ///
    /// A probe answer is fixed text and no arguments; a session engine needs a
    /// stub CLI that reads its arguments, writes several stream lines, blocks,
    /// or exits non-zero. `body` is a complete host script — `cmd` syntax on
    /// Windows, `sh` elsewhere — written verbatim, so one test never has to
    /// know two languages.
    #[must_use]
    pub fn set_command_script(&self, name: &str, body: &str) -> PathBuf {
        let unique = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stem = format!(
            "{}-{}-{unique}",
            name.to_ascii_lowercase().replace(['.', '/'], "-"),
            std::process::id()
        );
        let file_name = if cfg!(windows) {
            format!("{stem}.cmd")
        } else {
            stem
        };
        let path = self.root.join("probes").join(file_name);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("the command script directory is created");
        }
        // A `.cmd` file with bare LF endings is misparsed by `cmd`: it cuts long
        // lines and loses a character of the next one, which turns a fixture that
        // reads stdin into a syntax error. Normalising here keeps every stub
        // readable in the test that writes it.
        #[cfg(windows)]
        let body = body.replace("\r\n", "\n").replace('\n', "\r\n");

        fs::write(&path, body).expect("the command script is written");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mut permissions = fs::metadata(&path)
                .expect("the command script exists")
                .permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&path, permissions).expect("the command script is executable");
        }

        self.lock(&self.probes)
            .insert(name.to_ascii_lowercase(), path.clone());
        path
    }

    /// Every program path [`Platform::command`] was asked to build, in order.
    ///
    /// A resolver test counts these to prove that a resolved snapshot is not
    /// re-probed and that an invalidation really does probe again.
    #[must_use]
    pub fn command_calls(&self) -> Vec<PathBuf> {
        self.lock(&self.commands).clone()
    }

    /// Makes [`Platform::set_private_file_permissions`] fail for every call.
    ///
    /// A private file that cannot be restricted must be deleted rather than left
    /// world-readable, and only a failing seam can prove that.
    pub fn refuse_private_permissions(&self) {
        self.refuse_private.store(true, Ordering::Relaxed);
    }

    /// Every path this fake was asked to reveal, in request order.
    #[must_use]
    pub fn revealed_paths(&self) -> Vec<PathBuf> {
        self.lock(&self.revealed).clone()
    }

    /// Every URL this fake was asked to open, in request order.
    #[must_use]
    pub fn opened_urls(&self) -> Vec<String> {
        self.lock(&self.opened_urls).clone()
    }

    /// Every installer path this fake was asked to launch, in request order.
    #[must_use]
    pub fn launched_installers(&self) -> Vec<PathBuf> {
        self.lock(&self.launched_installers).clone()
    }

    fn env(&self) -> MutexGuard<'_, BTreeMap<String, String>> {
        self.lock(&self.env)
    }

    fn path(&self) -> MutexGuard<'_, Vec<PathBuf>> {
        self.lock(&self.path_dirs)
    }

    fn lock<'a, T>(&self, mutex: &'a Mutex<T>) -> MutexGuard<'a, T> {
        mutex.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the host script that reproduces `response` and names it after the
    /// fixture stem.
    fn write_probe_script(&self, name: &str, response: &ProbeResponse) -> PathBuf {
        let unique = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stem = format!(
            "{}-{}-{unique}",
            name.to_ascii_lowercase().replace(['.', '/'], "-"),
            std::process::id()
        );
        let (file_name, body) = probe_script_body(&stem, response);
        let path = self.root.join("probes").join(file_name);

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("the probe directory is created");
        }
        fs::write(&path, body).expect("the probe script is written");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mut permissions = fs::metadata(&path)
                .expect("the probe script exists")
                .permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(&path, permissions).expect("the probe script is executable");
        }

        path
    }

    fn probe_script(&self, program: &Path) -> Option<PathBuf> {
        let stem = program.file_stem()?.to_string_lossy().to_ascii_lowercase();

        self.lock(&self.probes).get(&stem).cloned()
    }

    fn scripted_command(&self, script: &Path) -> Command {
        #[cfg(windows)]
        {
            // A batch file needs an interpreter, so the script gets `cmd /C` and
            // the caller's arguments arrive as `%1`, `%2`, ... for the script.
            //
            // The script is named relative to its own folder: an absolute path
            // under `cmd /C` hits the classic quoting trap, and a per-user temp
            // root may contain a space. The `.\` prefix also keeps `cmd` from
            // searching PATH, so this works where
            // `NoDefaultCurrentDirectoryInExePath` is set.
            let mut command = super::native().command(Path::new("cmd.exe"));

            match (script.parent(), script.file_name()) {
                (Some(directory), Some(name)) => {
                    command
                        .current_dir(directory)
                        .arg("/C")
                        .arg(format!(".\\{}", name.to_string_lossy()));
                }
                _ => {
                    command.arg("/C").arg(script);
                }
            }

            command
        }

        #[cfg(unix)]
        {
            super::native().command(script)
        }
    }
}

impl Default for FakePlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for FakePlatform {
    fn drop(&mut self) {
        // Best effort: a spawned child may still hold a handle inside the tree.
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Platform for FakePlatform {
    fn cache_dir(&self) -> Result<PathBuf, AppError> {
        Ok(self.dirs.cache.clone())
    }

    fn config_dir(&self) -> Result<PathBuf, AppError> {
        Ok(self.dirs.config.clone())
    }

    fn temp_dir(&self) -> Result<PathBuf, AppError> {
        Ok(self.dirs.temp.clone())
    }

    fn home_dir(&self) -> Result<PathBuf, AppError> {
        Ok(self.dirs.home.clone())
    }

    fn env_var(&self, key: &str) -> Option<String> {
        self.env()
            .get(key)
            .filter(|value| !value.trim().is_empty())
            .cloned()
    }

    fn find_on_path(&self, exe: &str) -> Option<PathBuf> {
        let directories = self.path().clone();
        let candidates = executable_names(exe);

        find_in_directories(directories, &candidates, &is_executable_file)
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
        // Behave like the host: a resolver test then exercises the same ladder
        // order the product uses on this platform.
        super::native().environment_bin_dirs()
    }

    fn command(&self, program: &Path) -> Command {
        self.lock(&self.commands).push(program.to_path_buf());

        if let Some(script) = self.probe_script(program) {
            return self.scripted_command(&script);
        }

        // Delegate the spawn policy, so a test process is created exactly like a
        // product one: no console window on Windows, its own process group on
        // Unix. A hand-rolled `Command::new` here would hide console-flag and
        // process-group regressions until a user saw them.
        super::native().command(program)
    }

    fn terminate_tree(&self, child: &mut Child) -> Result<(), AppError> {
        self.lock(&self.terminated).push(child.id());

        // Delegate termination too. The fake exists to record the call and to
        // isolate paths and environment, not to re-implement process control:
        // a local `kill` + `wait` pair would block on an exited child, mask a
        // failed kill as success, and leave a session's grandchildren running —
        // the exact defects the real adapters are tested against.
        super::native().terminate_tree(child)
    }

    fn reveal(&self, path: &Path) -> Result<(), AppError> {
        self.lock(&self.revealed).push(path.to_path_buf());
        Ok(())
    }

    fn open_url(&self, url: &str) -> Result<(), AppError> {
        // Recorded, never spawned: an updater test that really opened a browser
        // would reach the network and take the developer's focus with it.
        self.lock(&self.opened_urls).push(url.to_owned());
        Ok(())
    }

    fn launch_installer(&self, path: &Path) -> Result<(), AppError> {
        // Recorded, not executed: the assertion is which verified artifact was
        // handed over, not what an installer would do to the host.
        self.lock(&self.launched_installers)
            .push(path.to_path_buf());
        Ok(())
    }

    fn set_private_file_permissions(&self, path: &Path) -> Result<(), AppError> {
        if self.refuse_private.load(Ordering::Relaxed) {
            return Err(AppError::new(
                crate::error::ErrorCode::StorageIo,
                "Simulated failure to restrict a private file",
            ));
        }

        // Delegate like `command` and `terminate_tree`: a storage test must
        // observe the real mode, so a silently ignored chmod would hide a
        // privacy regression until a user's profile file was world-readable.
        super::native().set_private_file_permissions(path)
    }

    fn make_executable(&self, path: &Path) -> Result<(), AppError> {
        super::native().make_executable(path)
    }
}

/// The script body that reproduces `response`, and the file name to use.
///
/// Windows needs an interpreter (`cmd /C`) and therefore an extension; Unix runs
/// the file directly, so the extension would only get in the way.
fn probe_script_body(stem: &str, response: &ProbeResponse) -> (String, String) {
    #[cfg(windows)]
    {
        let mut body = String::from("@echo off\r\n");
        let exit_code = match response {
            ProbeResponse::Ok(text) => {
                push_echo_lines(&mut body, text, "\r\n", "echo ");
                0
            }
            ProbeResponse::Fail { text, code } => {
                push_echo_lines(&mut body, text, "\r\n", "echo ");
                *code
            }
            ProbeResponse::Hang => {
                body.push_str("ping -n 60 127.0.0.1 >nul\r\n");
                0
            }
        };
        body.push_str(&format!("exit /b {exit_code}\r\n"));

        (format!("{stem}.cmd"), body)
    }

    #[cfg(unix)]
    {
        let mut body = String::from("#!/bin/sh\n");
        let exit_code = match response {
            ProbeResponse::Ok(text) => {
                push_echo_lines(&mut body, text, "\n", "echo ");
                0
            }
            ProbeResponse::Fail { text, code } => {
                push_echo_lines(&mut body, text, "\n", "echo ");
                *code
            }
            ProbeResponse::Hang => {
                body.push_str("sleep 60\n");
                0
            }
        };
        body.push_str(&format!("exit {exit_code}\n"));

        (stem.to_owned(), body)
    }
}

/// Appends one `echo` per line of `text`; an empty text prints nothing.
fn push_echo_lines(body: &mut String, text: &str, newline: &str, prefix: &str) {
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        body.push_str(prefix);
        body.push_str(line.trim());
        body.push_str(newline);
    }
}
