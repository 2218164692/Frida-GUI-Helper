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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::error::AppError;

#[cfg(unix)]
use super::unix::{executable_names, is_executable_file};
#[cfg(windows)]
use super::windows::{executable_names, is_executable_file};

use super::{find_in_directories, Platform};

/// Distinguishes fake roots created inside one process.
static FAKE_ROOT_SEQ: AtomicU64 = AtomicU64::new(0);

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

    /// Every path this fake was asked to reveal, in request order.
    #[must_use]
    pub fn revealed_paths(&self) -> Vec<PathBuf> {
        self.lock(&self.revealed).clone()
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

    fn command(&self, program: &Path) -> Command {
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

    fn set_private_file_permissions(&self, path: &Path) -> Result<(), AppError> {
        // Delegate like `command` and `terminate_tree`: a storage test must
        // observe the real mode, so a silently ignored chmod would hide a
        // privacy regression until a user's profile file was world-readable.
        super::native().set_private_file_permissions(path)
    }
}
