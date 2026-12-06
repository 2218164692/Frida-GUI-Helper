//! Durable local state (ARCHITECTURE §4.8).
//!
//! Four stores — run profiles, settings, the local script library, and CodeShare
//! fingerprints — share one write discipline and one recovery policy:
//!
//! - **Atomic write.** The bytes go to a temp file in the target directory, the
//!   temp file is restricted to its owner (no-op where the OS already does it),
//!   written, and flushed; the existing file is then staged to
//!   `<name>.previous`; the temp file is renamed into place; the staged copy is
//!   removed. A crash at any point leaves either the old file or the new one,
//!   never a truncated one.
//! - **Recovery read.** When the primary file is missing but `.previous`
//!   survives, that copy is decoded first and only then promoted into place, so
//!   a half-written staged copy can never replace a readable document and a
//!   refused promotion is reported instead of ignored.
//! - **Quarantine, never overwrite.** Unreadable JSON — whichever copy was read
//!   — is renamed to `<name>.corrupt-<utc-timestamp>` and reported as
//!   [`ErrorCode::StorageCorrupt`]; `detail` names the quarantine file, never
//!   its directory, so an exported bundle cannot leak a home path. A file
//!   written by a newer schema is reported the same way but is left alone: a
//!   future build's data must not be destroyed by an older one.
//!
//! Each store keeps its document in memory behind a `Mutex`, so every read and
//! every read-modify-write is serialised and a concurrent save cannot
//! interleave with another one. A mutation is applied to a staged copy and only
//! adopted once the write succeeded, so memory never claims a value the disk
//! rejected and a failed write cannot trigger recovery side effects.
//!
//! ```
//! # use frida_gui_helper_lib::core::storage::{Settings, Storage};
//! # use frida_gui_helper_lib::platform::fake::FakePlatform;
//! # use std::sync::Arc;
//! let platform: Arc<dyn frida_gui_helper_lib::platform::Platform> =
//!     Arc::new(FakePlatform::new());
//! let storage = Storage::open(platform).expect("the stores open");
//! assert_eq!(storage.settings().get(), Settings::default());
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::toolchain::DEFAULT_MIRROR_BASE_URL;
use crate::error::{AppError, ErrorCode};
use crate::platform::Platform;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Deserializer, Serialize};

/// Maximum number of stored run profiles.
pub const MAX_PROFILES: usize = 200;

/// Maximum script source size a profile or a local script may carry (2 MiB).
pub const MAX_SCRIPT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of script variables one profile may carry.
pub const MAX_VARIABLES: usize = 100;

/// Maximum number of tags one local script may carry.
pub const MAX_TAGS: usize = 12;

/// Maximum length of a profile name, in characters.
const MAX_PROFILE_NAME_CHARS: usize = 200;

/// Maximum number of extra Frida CLI flags one profile may carry.
pub const MAX_PROFILE_EXTRA_ARGS: usize = 64;

/// Maximum length of one extra Frida CLI flag, in characters.
pub const MAX_EXTRA_ARG_CHARS: usize = 512;

/// Cap on one session log file, in megabytes, until the user changes it.
pub const DEFAULT_MAX_LOG_FILE_MB: u16 = 50;

/// Bounds a stored `logging.maxFileMb` is clamped to.
const MIN_MAX_LOG_FILE_MB: u16 = 1;
const MAX_MAX_LOG_FILE_MB: u16 = 500;

/// Maximum length of a script variable name, in characters.
const MAX_VARIABLE_NAME_CHARS: usize = 100;

/// Maximum size of one script variable value, in bytes.
const MAX_VARIABLE_VALUE_BYTES: usize = 64 * 1024;

/// Terminal drawer height bounds, in CSS pixels.
const MIN_TERMINAL_HEIGHT: u16 = 120;
const MAX_TERMINAL_HEIGHT: u16 = 800;

/// Terminal drawer height used until the user drags it (matches the shell).
const DEFAULT_TERMINAL_HEIGHT: u16 = 216;

/// Port the built-in MCP server listens on until the user picks another one.
pub const DEFAULT_MCP_PORT: u16 = 27045;

/// Lowest port the built-in MCP server may be told to use.
///
/// Ports below 1024 are privileged on every target this workbench ships for, so a
/// stored value in that range is a typo rather than a preference.
const MIN_MCP_PORT: u16 = 1024;

/// The frida-server path v1.0.9 used when a profile did not name one.
const DEFAULT_SERVER_PATH: &str = "/data/local/tmp/frida-server";

/// Schema version every store writes today.
const SCHEMA_VERSION: u32 = 1;

/// File names under the application's configuration directory.
const PROFILES_FILE: &str = "profiles.json";
const SETTINGS_FILE: &str = "settings.json";
const SCRIPTS_FILE: &str = "scripts.json";
const TRUST_FILE: &str = "codeshare-trust.json";

/// Distinguishes temp files created inside one process.
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Distinguishes generated ids created inside one process.
static ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Where a store gets the current time; replaced in tests to make ordering
/// deterministic instead of timing-dependent.
struct Clock(Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>);

impl Clock {
    /// The host clock.
    fn system() -> Self {
        Self(Arc::new(Utc::now))
    }

    /// The current time, from whichever clock is installed.
    fn now(&self) -> DateTime<Utc> {
        (self.0)()
    }
}

impl fmt::Debug for Clock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Clock")
    }
}

/// The four durable stores.
///
/// Construction reads every file once and fails on the first unreadable one, so
/// a corrupt store is reported at startup rather than on the first edit.
pub struct Storage {
    profiles: ProfileStore,
    settings: SettingsStore,
    scripts: LocalScriptStore,
    trust: Arc<TrustStore>,
}

impl Storage {
    /// Opens every store under the platform's configuration directory.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when a directory cannot be located,
    /// [`ErrorCode::StorageCorrupt`] when an existing file cannot be read.
    pub fn open(platform: Arc<dyn Platform>) -> Result<Self, AppError> {
        Ok(Self {
            profiles: ProfileStore::open(Arc::clone(&platform))?,
            settings: SettingsStore::open(Arc::clone(&platform))?,
            scripts: LocalScriptStore::open(Arc::clone(&platform))?,
            trust: Arc::new(TrustStore::open(platform)?),
        })
    }

    /// Run profiles.
    #[must_use]
    pub fn profiles(&self) -> &ProfileStore {
        &self.profiles
    }

    /// Application preferences.
    #[must_use]
    pub fn settings(&self) -> &SettingsStore {
        &self.settings
    }

    /// The local script library.
    #[must_use]
    pub fn scripts(&self) -> &LocalScriptStore {
        &self.scripts
    }

    /// CodeShare fingerprints the user reviewed.
    #[must_use]
    pub fn trust(&self) -> &TrustStore {
        self.trust.as_ref()
    }

    /// The same fingerprint store as a handle.
    ///
    /// The CodeShare client verifies and records fingerprints while the workbench
    /// reads them through [`Storage::trust`], so both need one instance rather
    /// than two in-memory copies of the same file.
    #[must_use]
    pub fn trust_store(&self) -> Arc<TrustStore> {
        Arc::clone(&self.trust)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The document itself.
    Primary,
    /// The copy an interrupted write staged.
    Previous,
}

impl Source {
    /// The path this copy occupies.
    fn path(self, file: &AtomicFile) -> PathBuf {
        match self {
            Self::Primary => file.path.clone(),
            Self::Previous => file.sibling(".previous"),
        }
    }
}

/// One JSON document on disk, written and read atomically.
struct AtomicFile {
    path: PathBuf,
    platform: Arc<dyn Platform>,
}

impl AtomicFile {
    fn new(path: PathBuf, platform: Arc<dyn Platform>) -> Self {
        Self { path, platform }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// The file name, used in messages that must not leak a home directory.
    ///
    /// A path without a file name reports its role instead of itself, so no
    /// message or `detail` can ever carry an absolute host path.
    fn label(&self) -> String {
        self.path.file_name().map_or_else(
            || "the stored document".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
    }

    /// Reads a document, preferring the primary copy over `.previous`.
    ///
    /// `Ok(None)` means no copy exists at all: the store starts empty. Nothing
    /// is moved or promoted here — only the caller knows whether the bytes
    /// decode — so an unreadable staged copy is still available to quarantine
    /// and a readable primary is never displaced by a stale one.
    fn read(&self) -> Result<Option<(Vec<u8>, Source)>, AppError> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some((bytes, Source::Primary))),
            Err(error) if error.kind() == ErrorKind::NotFound => {
                match fs::read(self.sibling(".previous")) {
                    Ok(bytes) => Ok(Some((bytes, Source::Previous))),
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(io_error("read a recovery copy", &error)),
                }
            }
            Err(error) => Err(io_error("read a stored document", &error)),
        }
    }

    /// Moves a decoded `.previous` copy into place.
    fn promote_previous(&self) -> Result<(), AppError> {
        fs::rename(self.sibling(".previous"), &self.path)
            .map_err(|error| io_error("restore the staged document", &error))
    }

    /// Replaces the document through the shared atomic-write primitive.
    fn write(&self, contents: &[u8]) -> Result<(), AppError> {
        let directory = self.directory()?;
        fs::create_dir_all(directory)
            .map_err(|error| io_error("create a storage directory", &error))?;

        let (mut temp, mut file) = TempFile::create(directory, &self.label())?;
        self.platform.set_private_file_permissions(temp.path())?;

        file.write_all(contents)
            .and_then(|()| file.sync_all())
            .map_err(|error| io_error("write a stored document", &error))?;
        drop(file);

        let previous = self.sibling(".previous");
        remove_if_present(&previous)?;
        let staged = match fs::metadata(&self.path) {
            Ok(_) => {
                fs::rename(&self.path, &previous)
                    .map_err(|error| io_error("stage the previous document", &error))?;
                true
            }
            Err(error) if error.kind() == ErrorKind::NotFound => false,
            Err(error) => return Err(io_error("inspect the current document", &error)),
        };

        if let Err(error) = fs::rename(temp.path(), &self.path) {
            if staged {
                let _ = fs::rename(&previous, &self.path);
            }
            return Err(io_error("replace a stored document", &error));
        }
        temp.disarm();

        if staged {
            let _ = fs::remove_file(&previous);
        }
        Ok(())
    }

    /// Moves an unreadable copy aside so the next write starts clean.
    ///
    /// Whichever copy was actually read is the one moved, so a corrupt staged
    /// copy cannot destroy a readable document.
    fn quarantine(&self, source: Source) -> Result<PathBuf, AppError> {
        let stamp = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let from = source.path(self);
        let mut name = from.as_os_str().to_owned();
        name.push(format!(".corrupt-{stamp}"));
        let target = PathBuf::from(name);

        fs::rename(&from, &target)
            .map_err(|error| io_error("preserve an unreadable document", &error))?;
        Ok(target)
    }

    fn directory(&self) -> Result<&Path, AppError> {
        self.path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| {
                storage_io("Cannot store data: the document path has no parent directory")
            })
    }

    fn sibling(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }
}

impl fmt::Debug for AtomicFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AtomicFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// A temp file that removes itself unless disarmed by a successful rename.
struct TempFile {
    path: PathBuf,
    armed: bool,
}

impl TempFile {
    /// Creates a uniquely named temp file next to the document it will replace.
    fn create(directory: &Path, label: &str) -> Result<(Self, fs::File), AppError> {
        for _ in 0..16 {
            let sequence = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!(".{label}-{}-{sequence}.tmp", std::process::id()));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok((Self { path, armed: true }, file)),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(io_error("create a temporary document", &error)),
            }
        }

        Err(storage_io(format!(
            "Unable to create a temporary file for {label} after 16 attempts"
        )))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Keeps the file: the rename into place already consumed it.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Why a stored document cannot be used as it stands.
enum Rejected {
    /// The bytes are not the JSON this store writes.
    Corrupt(String),
    /// The file was written by a schema version this build does not know.
    UnsupportedSchema { found: u32, supported: u32 },
}

/// Loads a document, applying the shared corruption policy.
fn load_document<T>(
    file: &AtomicFile,
    decode: impl FnOnce(&[u8]) -> Result<T, Rejected>,
    empty: impl FnOnce() -> T,
) -> Result<T, AppError> {
    let Some((bytes, source)) = file.read()? else {
        return Ok(empty());
    };

    match decode(&bytes) {
        Ok(document) => {
            if source == Source::Previous {
                file.promote_previous()?;
            }
            Ok(document)
        }
        Err(Rejected::UnsupportedSchema { found, supported }) => Err(storage_corrupt(format!(
            "{} uses schema version {found}, and this build supports {supported}",
            file.label()
        ))
        .with_detail(format!(
            "{} was left untouched so a newer build can still read it",
            file.label()
        ))),
        Err(Rejected::Corrupt(reason)) => {
            let quarantined = file.quarantine(source)?;
            Err(storage_corrupt(format!(
                "{} could not be read; it was preserved and the store starts empty",
                file.label()
            ))
            .with_detail(format!(
                "{} moved to {}: {reason}",
                file.label(),
                display_name(&quarantined)
            )))
        }
    }
}

/// Writes a document through the shared atomic-write primitive.
fn save_document<T: Serialize>(file: &AtomicFile, document: &T) -> Result<(), AppError> {
    let mut bytes = serde_json::to_vec_pretty(document).map_err(|error| {
        AppError::internal(format!("Unable to serialise a stored document: {error}"))
    })?;
    bytes.push(b'\n');
    file.write(&bytes)
}

/// Writes a staged document and adopts it only when the write succeeded.
///
/// Every mutation is applied to a clone and committed here, so a failed write
/// leaves both the file and the in-memory document exactly as they were: no
/// dirty state to reconcile and no recovery side effect during a failed write.
fn commit_document<T: Serialize>(
    file: &AtomicFile,
    state: &mut T,
    document: T,
) -> Result<(), AppError> {
    save_document(file, &document)?;
    *state = document;
    Ok(())
}

/// A profile the workbench can launch again with one click.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    /// Stable identifier, generated on first save.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Serial of the device the profile was saved against.
    #[serde(default)]
    pub device_serial: String,
    /// Android package name, when the target is a package.
    #[serde(default)]
    pub package_name: String,
    /// Attach target: a pid, a process name, or a package name.
    #[serde(default)]
    pub target: String,
    /// `attach` or `spawn`.
    #[serde(default)]
    pub mode: String,
    /// `pid`, `name`, or `package`.
    #[serde(default)]
    pub target_kind: String,
    /// Name shown for the script in the editor.
    #[serde(default)]
    pub script_name: String,
    /// Inline script source, capped at [`MAX_SCRIPT_BYTES`].
    #[serde(default)]
    pub script_source: String,
    /// Id of the local script or hub template the source came from.
    #[serde(default, rename = "scriptID")]
    pub script_id: String,
    /// Script variables the profile was saved with.
    #[serde(default, deserialize_with = "null_as_default")]
    pub variables: BTreeMap<String, String>,
    /// Device path of `frida-server`.
    #[serde(default)]
    pub server_path: String,
    /// Creation time, RFC 3339 in UTC.
    #[serde(default)]
    pub created_at: String,
    /// Last modification time, RFC 3339 in UTC.
    #[serde(default)]
    pub updated_at: String,
    /// Last successful run, RFC 3339 in UTC; empty until the profile is used.
    #[serde(default)]
    pub last_run_at: String,
    /// Extra Frida CLI flags the profile runs with.
    ///
    /// Bounded by [`MAX_PROFILE_EXTRA_ARGS`] and [`MAX_EXTRA_ARG_CHARS`] because
    /// this is the one free-form list a profile persists: everything else it
    /// carries is validated against a closed set.
    #[serde(default, deserialize_with = "null_as_default")]
    pub extra_args: Vec<String>,
}

/// The editable half of a [`Profile`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSaveRequest {
    /// Existing profile to replace; empty creates a new one.
    #[serde(default)]
    pub id: String,
    /// Display name; derived from the target when empty.
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub device_serial: String,
    #[serde(default)]
    pub package_name: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub target_kind: String,
    #[serde(default)]
    pub script_name: String,
    #[serde(default)]
    pub script_source: String,
    #[serde(default, rename = "scriptID")]
    pub script_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub variables: BTreeMap<String, String>,
    #[serde(default)]
    pub server_path: String,
    /// Extra Frida CLI flags, trimmed and bounded by [`normalize_extra_args`].
    #[serde(default, deserialize_with = "null_as_default")]
    pub extra_args: Vec<String>,
}

/// The on-disk shape of `profiles.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfilesDocument {
    #[serde(default = "schema_version")]
    version: u32,
    #[serde(default, rename = "lastProfileID")]
    last_profile_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    profiles: Vec<Profile>,
}

impl ProfilesDocument {
    fn empty() -> Self {
        Self {
            version: SCHEMA_VERSION,
            last_profile_id: String::new(),
            profiles: Vec::new(),
        }
    }
}

/// Run profiles, persisted in `profiles.json`.
#[derive(Debug)]
pub struct ProfileStore {
    file: AtomicFile,
    clock: Clock,
    state: Mutex<ProfilesDocument>,
}

impl ProfileStore {
    /// Opens the profile store under the platform's configuration directory.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the directory cannot be located,
    /// [`ErrorCode::StorageCorrupt`] when the file cannot be read.
    pub fn open(platform: Arc<dyn Platform>) -> Result<Self, AppError> {
        let path = platform.config_dir()?.join(PROFILES_FILE);
        let file = AtomicFile::new(path, platform);
        let state = load_document(&file, decode_profiles, ProfilesDocument::empty)?;

        Ok(Self {
            file,
            clock: Clock::system(),
            state: Mutex::new(state),
        })
    }

    /// The file this store owns.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// Replaces the clock, so tests can make ordering deterministic.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        self.clock = Clock(Arc::new(clock));
        self
    }

    /// Profiles ordered by most recent run, then most recent edit, then name.
    #[must_use]
    pub fn list(&self) -> Vec<Profile> {
        let mut profiles = lock(&self.state).profiles.clone();
        profiles.sort_by(|left, right| {
            right
                .last_run_at
                .cmp(&left.last_run_at)
                .then_with(|| right.updated_at.cmp(&left.updated_at))
                .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
                .then_with(|| left.id.cmp(&right.id))
        });
        profiles
    }

    /// Returns one profile.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a blank id, [`ErrorCode::Internal`] when
    /// no profile carries it.
    pub fn get(&self, id: &str) -> Result<Profile, AppError> {
        let id = require_id(id, "profile")?;
        lock(&self.state)
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned()
            .ok_or_else(|| profile_not_found(id))
    }

    /// Creates or replaces a profile, filling in the documented defaults.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] when a field is out of bounds or the
    /// [`MAX_PROFILES`] limit is reached, [`ErrorCode::StorageIo`] when the
    /// document cannot be written.
    pub fn save(&self, request: ProfileSaveRequest) -> Result<Profile, AppError> {
        let request = normalize_profile_request(request)?;
        let mut state = lock(&self.state);
        let now = self.timestamp();

        let mut saved = Profile {
            id: request.id.clone(),
            name: request.name,
            device_serial: request.device_serial,
            package_name: request.package_name,
            target: request.target,
            mode: request.mode,
            target_kind: request.target_kind,
            script_name: request.script_name,
            script_source: request.script_source,
            script_id: request.script_id,
            variables: request.variables,
            server_path: request.server_path,
            created_at: now.clone(),
            updated_at: now,
            last_run_at: String::new(),
            extra_args: request.extra_args,
        };
        if saved.id.is_empty() {
            saved.id = new_id();
        }

        let mut next = state.clone();
        match next
            .profiles
            .iter()
            .position(|profile| profile.id == saved.id)
        {
            Some(index) => {
                saved.created_at = next.profiles[index].created_at.clone();
                saved.last_run_at = next.profiles[index].last_run_at.clone();
                next.profiles[index] = saved.clone();
            }
            None => {
                if !request.id.is_empty() {
                    return Err(profile_not_found(&request.id));
                }
                if next.profiles.len() >= MAX_PROFILES {
                    return Err(invalid_input(format!(
                        "The profile limit of {MAX_PROFILES} has been reached"
                    )));
                }
                next.profiles.push(saved.clone());
            }
        }

        commit_profiles(&self.file, &mut state, next)?;
        Ok(saved)
    }

    /// Removes a profile and clears the last-run pointer when it named it.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a blank id, [`ErrorCode::Internal`] when
    /// no profile carries it.
    pub fn delete(&self, id: &str) -> Result<(), AppError> {
        let id = require_id(id, "profile")?;
        let mut state = lock(&self.state);
        if !state.profiles.iter().any(|profile| profile.id == id) {
            return Err(profile_not_found(id));
        }

        let mut next = state.clone();
        next.profiles.retain(|profile| profile.id != id);
        if next.last_profile_id == id {
            next.last_profile_id.clear();
        }

        commit_profiles(&self.file, &mut state, next)
    }

    /// The profile that was run last, or `None` before the first run.
    ///
    /// A pointer left behind by a hand-edited file is repaired and persisted.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the repair cannot be written.
    pub fn last(&self) -> Result<Option<Profile>, AppError> {
        let mut state = lock(&self.state);
        if state.last_profile_id.is_empty() {
            return Ok(None);
        }

        if let Some(profile) = state
            .profiles
            .iter()
            .find(|profile| profile.id == state.last_profile_id)
        {
            return Ok(Some(profile.clone()));
        }

        let mut next = state.clone();
        next.last_profile_id.clear();
        commit_profiles(&self.file, &mut state, next)?;
        Ok(None)
    }

    /// Records a successful run of `id` and makes it the last-used profile.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a blank id, [`ErrorCode::Internal`] when
    /// no profile carries it, [`ErrorCode::StorageIo`] on a failed write.
    pub fn mark_run(&self, id: &str) -> Result<Profile, AppError> {
        let id = require_id(id, "profile")?;
        let mut state = lock(&self.state);
        let now = self.timestamp();

        let mut next = state.clone();
        let Some(profile) = next.profiles.iter_mut().find(|profile| profile.id == id) else {
            return Err(profile_not_found(id));
        };
        profile.last_run_at = now;
        let updated = profile.clone();
        next.last_profile_id = id.to_owned();

        commit_profiles(&self.file, &mut state, next)?;
        Ok(updated)
    }

    fn timestamp(&self) -> String {
        format_timestamp(self.clock.now())
    }
}

/// Writes a staged profile document and adopts it only when the write succeeded.
fn commit_profiles(
    file: &AtomicFile,
    state: &mut ProfilesDocument,
    mut next: ProfilesDocument,
) -> Result<(), AppError> {
    next.version = SCHEMA_VERSION;
    commit_document(file, state, next)
}

fn decode_profiles(bytes: &[u8]) -> Result<ProfilesDocument, Rejected> {
    let document: ProfilesDocument =
        serde_json::from_slice(bytes).map_err(|error| Rejected::Corrupt(error.to_string()))?;

    if document.version != SCHEMA_VERSION {
        return Err(Rejected::UnsupportedSchema {
            found: document.version,
            supported: SCHEMA_VERSION,
        });
    }

    let mut seen = BTreeSet::new();
    for profile in &document.profiles {
        if profile.id.trim().is_empty() {
            return Err(Rejected::Corrupt("a profile is missing its id".to_owned()));
        }
        if !seen.insert(profile.id.clone()) {
            return Err(Rejected::Corrupt(format!(
                "duplicate profile id: {}",
                profile.id
            )));
        }
    }

    Ok(document)
}

/// Applies the documented defaults and limits to a save request.
fn normalize_profile_request(
    mut request: ProfileSaveRequest,
) -> Result<ProfileSaveRequest, AppError> {
    request.id = request.id.trim().to_owned();
    request.name = request.name.trim().to_owned();
    request.device_serial = request.device_serial.trim().to_owned();
    request.package_name = request.package_name.trim().to_owned();
    request.target = request.target.trim().to_owned();
    request.mode = request.mode.trim().to_ascii_lowercase();
    request.target_kind = request.target_kind.trim().to_ascii_lowercase();
    request.script_name = request.script_name.trim().to_owned();
    request.script_id = request.script_id.trim().to_owned();
    request.server_path = request.server_path.trim().to_owned();
    request.extra_args = normalize_extra_args(request.extra_args);

    if request.mode.is_empty() {
        request.mode = "attach".to_owned();
    }
    if !matches!(request.mode.as_str(), "attach" | "spawn") {
        return Err(invalid_input(format!(
            "Unsupported run mode: {}",
            request.mode
        )));
    }

    if request.target_kind.is_empty() {
        request.target_kind = "name".to_owned();
    }
    if request.mode == "spawn" {
        request.target_kind = "package".to_owned();
    }
    if !matches!(request.target_kind.as_str(), "pid" | "name" | "package") {
        return Err(invalid_input(format!(
            "Unsupported target kind: {}",
            request.target_kind
        )));
    }

    if request.target.is_empty() && !request.package_name.is_empty() {
        request.target = request.package_name.clone();
    }
    if request.package_name.is_empty() && request.target_kind == "package" {
        request.package_name = request.target.clone();
    }
    if request.server_path.is_empty() {
        request.server_path = DEFAULT_SERVER_PATH.to_owned();
    }
    if request.name.is_empty() {
        request.name = [
            request.package_name.as_str(),
            request.target.as_str(),
            request.script_name.as_str(),
        ]
        .into_iter()
        .find(|candidate| !candidate.trim().is_empty())
        .map_or_else(|| "Untitled profile".to_owned(), str::to_owned);
    }
    if request.name.chars().count() > MAX_PROFILE_NAME_CHARS {
        return Err(invalid_input(format!(
            "A profile name cannot exceed {MAX_PROFILE_NAME_CHARS} characters"
        )));
    }
    if request.script_source.len() > MAX_SCRIPT_BYTES {
        return Err(invalid_input(format!(
            "The script source is too large: {} bytes, the limit is 2 MiB",
            request.script_source.len()
        )));
    }
    if request.variables.len() > MAX_VARIABLES {
        return Err(invalid_input(format!(
            "A profile cannot carry more than {MAX_VARIABLES} variables"
        )));
    }

    let mut variables = BTreeMap::new();
    for (key, value) in request.variables {
        let key = key.trim();
        if key.is_empty() {
            return Err(invalid_input("A script variable name cannot be blank"));
        }
        if key.chars().count() > MAX_VARIABLE_NAME_CHARS {
            return Err(invalid_input(format!(
                "A script variable name cannot exceed {MAX_VARIABLE_NAME_CHARS} characters: {key}"
            )));
        }
        if value.len() > MAX_VARIABLE_VALUE_BYTES {
            return Err(invalid_input(format!(
                "The value of script variable {key} is too large"
            )));
        }
        variables.insert(key.to_owned(), value);
    }
    request.variables = variables;

    Ok(request)
}

/// Trims the extra CLI flags, drops the blank ones, and bounds the list.
///
/// The bound is applied rather than refused: this list is a convenience a user
/// typed, and a profile that cannot be saved loses more than an over-long flag
/// gains. No real Frida flag approaches [`MAX_EXTRA_ARG_CHARS`].
fn normalize_extra_args(args: Vec<String>) -> Vec<String> {
    args.into_iter()
        .map(|argument| argument.trim().to_owned())
        .filter(|argument| !argument.is_empty())
        .take(MAX_PROFILE_EXTRA_ARGS)
        .map(|argument| {
            argument
                .chars()
                .take(MAX_EXTRA_ARG_CHARS)
                .collect::<String>()
        })
        .collect()
}

/// Theme the workbench renders with; dark is the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    /// Dark chrome, the default.
    #[default]
    Dark,
    /// Light chrome.
    Light,
    /// Follow the operating system.
    System,
}

impl Theme {
    /// The string this theme carries on disk.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::System => "system",
        }
    }

    /// Reads a stored theme, ignoring anything this build does not know.
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "dark" => Some(Self::Dark),
            "light" => Some(Self::Light),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for Theme {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse(&raw).unwrap_or_default())
    }
}

/// Explicit tool paths that override the resolution ladder (§5.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ToolchainSettings {
    /// User-chosen `adb` executable, tried before the system ladder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adb_override: Option<String>,
    /// User-chosen `frida` executable, tried before the system ladder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frida_override: Option<String>,
}

impl ToolchainSettings {
    /// The override for `"adb"` or `"frida"`, if one is configured.
    #[must_use]
    pub fn override_for(&self, tool: &str) -> Option<&str> {
        match tool {
            "adb" => self.adb_override.as_deref(),
            "frida" => self.frida_override.as_deref(),
            _ => None,
        }
    }
}

/// Whether the built-in MCP server starts with the application.
pub const fn default_mcp_enabled() -> bool {
    true
}

/// The port the built-in MCP server listens on by default.
pub const fn default_mcp_port() -> u16 {
    DEFAULT_MCP_PORT
}

/// Whether the built-in MCP server requires a bearer token by default.
pub const fn default_mcp_require_auth() -> bool {
    true
}

/// Preferences for the built-in MCP server, persisted under `mcp` in
/// `settings.json`.
///
/// Every field carries a default, so `settings.json` written by a build that did
/// not know about MCP still loads: the server simply comes up with its defaults.
/// `auth_token` deliberately defaults to the empty string rather than to a
/// generated one, because [`Settings::default`] must stay deterministic — the
/// token is generated, and persisted, by the caller that is about to serve it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct McpSettings {
    /// Whether the server starts automatically when the application opens.
    #[serde(default = "default_mcp_enabled")]
    pub enabled: bool,
    /// Loopback port the server listens on.
    #[serde(default = "default_mcp_port")]
    pub port: u16,
    /// Whether every request must carry the bearer token.
    #[serde(default = "default_mcp_require_auth")]
    pub require_auth: bool,
    /// Bearer token clients present; blank until one is generated.
    #[serde(default)]
    pub auth_token: String,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            enabled: default_mcp_enabled(),
            port: default_mcp_port(),
            require_auth: default_mcp_require_auth(),
            auth_token: String::new(),
        }
    }
}

impl McpSettings {
    /// Trims the token and refuses a port no unprivileged process can bind.
    fn normalize(&mut self) {
        self.auth_token = self.auth_token.trim().to_owned();
        if self.port < MIN_MCP_PORT {
            self.port = DEFAULT_MCP_PORT;
        }
    }
}

/// Loopback endpoint a `frida-gadget` listens on by default.
///
/// Gadget mode has no `adb` channel at all: the gadget is embedded in the app,
/// so the only way in is the TCP endpoint it opens, and `27042` is the port
/// Frida's own Gadget configuration names by default.
pub const DEFAULT_GADGET_HOST: &str = "127.0.0.1:27042";

/// Process name a Gadget endpoint exposes when it has no better one.
///
/// Frida's own Gadget device reports exactly one process, named `Gadget`, so a
/// target left blank in Gadget mode resolves to this name instead of failing.
pub const DEFAULT_GADGET_TARGET: &str = "Gadget";

/// How a session reaches the device's `frida-server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    /// Over USB, through an `adb`-visible serial.
    #[default]
    Usb,
    /// Over the network, to a `frida-server` listening on `host:port`.
    Remote,
    /// Over the network, to a `frida-gadget` embedded in the app itself.
    ///
    /// A Gadget needs no `adb`, no root, and no `frida-server` binary: it
    /// listens inside the process it was built into, which is the only option a
    /// jailed device or a USB iPhone offers.
    Gadget,
}

impl ConnectionMode {
    /// The wire name, so a tool can report the mode without a second match.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::Remote => "remote",
            Self::Gadget => "gadget",
        }
    }
}

/// The endpoint and token one request connects with, after the saved connection
/// has been consulted.
///
/// `remote_host: None` means USB, and the caller must then use its serial. A
/// `token` only ever appears beside a host: the Frida CLI accepts `--token`
/// beside `-H` alone, so a token on a USB request is discarded rather than
/// carried to a process that would ignore it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResolvedConnection {
    /// `host:port` of the remote `frida-server`, when the request is remote.
    pub remote_host: Option<String>,
    /// Bearer token the remote server requires, when one is known.
    pub token: Option<String>,
    /// Whether the endpoint is a `frida-gadget` rather than a `frida-server`.
    ///
    /// A gadget has no `adb`, no root, and no device-side binary, so every
    /// consumer that would probe an Android device reads this flag first.
    pub is_gadget: bool,
}

impl ResolvedConnection {
    /// A USB connection: no endpoint and no token.
    #[must_use]
    pub fn usb() -> Self {
        Self::default()
    }

    /// Whether the request goes over the network.
    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.remote_host.is_some()
    }

    /// Whether the endpoint is a `frida-gadget` embedded in the app.
    #[must_use]
    pub fn is_gadget(&self) -> bool {
        self.is_gadget
    }
}

/// Where sessions connect: the USB serial, or a remote endpoint and its token.
///
/// Both address fields are plain strings rather than a parsed URL: the value is
/// handed to the Frida CLI verbatim, and parsing it here would silently "fix" a
/// typo into a host the user never meant. Validation happens where the value is
/// used, so an invalid entry is rejected with an explanation instead of being
/// rewritten.
///
/// `token` is a secret. It is persisted because a remote endpoint usually needs
/// it on every launch, it is registered with the diagnostics ring for
/// redaction, and it is never part of a DTO, a log line, or an exported bundle.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ConnectionSettings {
    /// USB or remote.
    pub mode: ConnectionMode,
    /// `host:port` of a remote `frida-server`; empty in USB mode.
    pub remote_host: String,
    /// Bearer token the remote server requires; empty when it requires none.
    pub token: String,
}

impl ConnectionSettings {
    /// Trims both addresses and strips control characters.
    ///
    /// A pasted host or token can carry a NUL or a stray newline, and either one
    /// would make the value unusable at spawn time in a way no `frida` message
    /// explains. Stripping them at the store boundary means every reader sees a
    /// value the CLI can actually receive.
    fn normalize(&mut self) {
        self.remote_host = sanitize_setting_value(&self.remote_host);
        self.token = sanitize_setting_value(&self.token);
    }

    /// Combines a request's optional endpoint and token with the saved ones.
    ///
    /// The precedence is the workflow. An explicit `host:port` on the request
    /// wins, so a caller can address a second endpoint without saving it — but
    /// the saved token is inherited only for the host it belongs to, because
    /// reusing it for a different host would send a secret to a machine that
    /// never issued it. With no explicit host, a saved *remote* mode is the
    /// default, which is what lets every command work without repeating the
    /// address the user already configured.
    #[must_use]
    pub fn resolve(&self, remote_host: Option<&str>, token: Option<&str>) -> ResolvedConnection {
        let requested_host = remote_host.map(str::trim).filter(|host| !host.is_empty());
        let requested_token = token.map(str::trim).filter(|token| !token.is_empty());
        let stored_host = self.remote_host.trim();

        if let Some(host) = requested_host {
            let token = match requested_token {
                Some(token) => Some(token.to_owned()),
                None if host == stored_host => self.stored_token(),
                None => None,
            };

            // An explicit endpoint is a gadget only when it *is* the saved one:
            // another host may just as well be a real `frida-server`, and
            // guessing would skip the `adb` probes the server needs.
            let is_gadget = self.mode == ConnectionMode::Gadget
                && (host == stored_host || (stored_host.is_empty() && host == DEFAULT_GADGET_HOST));

            return ResolvedConnection {
                remote_host: Some(host.to_owned()),
                token,
                is_gadget,
            };
        }

        if self.mode == ConnectionMode::Gadget {
            // Gadget mode always has an endpoint, and never falls through to
            // USB: a gadget is reached over TCP even when nothing is saved,
            // which is what makes "attach to the Gadget" work on first use.
            let host = if stored_host.is_empty() {
                DEFAULT_GADGET_HOST
            } else {
                stored_host
            };

            return ResolvedConnection {
                remote_host: Some(host.to_owned()),
                token: requested_token
                    .map(str::to_owned)
                    .or_else(|| self.stored_token()),
                is_gadget: true,
            };
        }

        if self.mode == ConnectionMode::Remote && !stored_host.is_empty() {
            return ResolvedConnection {
                remote_host: Some(stored_host.to_owned()),
                token: requested_token
                    .map(str::to_owned)
                    .or_else(|| self.stored_token()),
                is_gadget: false,
            };
        }

        ResolvedConnection::usb()
    }

    /// The saved token, when it is not blank.
    fn stored_token(&self) -> Option<String> {
        let token = self.token.trim();
        (!token.is_empty()).then(|| token.to_owned())
    }
}

/// Trims a persisted string and removes every control character from it.
fn sanitize_setting_value(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|character| !character.is_control())
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Whether a session's output is also written to a file on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSaveMode {
    /// Nothing is written; the retained ring and the terminal tab are all there is.
    #[default]
    Off,
    /// One file per session under `<config>/logs`, which the app owns.
    AppDir,
    /// One file per session under the user's own directory.
    CustomDir,
}

impl LogSaveMode {
    /// The string this mode carries on disk.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::AppDir => "app_dir",
            Self::CustomDir => "custom_dir",
        }
    }

    /// Reads a stored mode, ignoring anything this build does not know.
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "off" => Some(Self::Off),
            "app_dir" => Some(Self::AppDir),
            "custom_dir" => Some(Self::CustomDir),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for LogSaveMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse(&raw).unwrap_or_default())
    }
}

/// Where a session's output is also written, and how large that file may grow.
///
/// The mode and the directory are separate on purpose: switching to `AppDir`
/// must not forget the custom directory the user already picked, so a toggle is
/// a one-field change rather than a destructive one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LoggingSettings {
    /// Whether output is written to disk at all.
    pub mode: LogSaveMode,
    /// Directory `CustomDir` writes into; empty falls back to the app directory.
    pub custom_dir: String,
    /// Cap on one session's log file, in megabytes.
    pub max_file_mb: u16,
}

impl Default for LoggingSettings {
    fn default() -> Self {
        Self {
            mode: LogSaveMode::Off,
            custom_dir: String::new(),
            max_file_mb: DEFAULT_MAX_LOG_FILE_MB,
        }
    }
}

impl LoggingSettings {
    /// Trims the directory and clamps the cap to a size a disk can hold.
    fn normalize(&mut self) {
        self.custom_dir = sanitize_setting_value(&self.custom_dir);
        self.max_file_mb = self
            .max_file_mb
            .clamp(MIN_MAX_LOG_FILE_MB, MAX_MAX_LOG_FILE_MB);
    }

    /// The cap in bytes, as the session engine measures it.
    #[must_use]
    pub fn max_file_bytes(&self) -> u64 {
        u64::from(self.max_file_mb) * 1024 * 1024
    }
}

/// Application preferences, persisted in `settings.json`.
///
/// Every field is optional on read: a partial file (an older build, or a
/// hand-edited one) keeps the default for whatever it omits, and fields this
/// build does not know are ignored rather than treated as corruption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Explicit tool paths.
    pub toolchain: ToolchainSettings,
    /// Optional managed tool directory; empty means system-only.
    pub managed_dir: String,
    /// Base URL managed downloads come from.
    pub mirror_base_url: String,
    /// Explicit proxy for downloads; empty means "use the system proxy".
    pub proxy_url: String,
    /// Colour theme.
    pub theme: Theme,
    /// Terminal drawer height in CSS pixels.
    #[serde(
        default = "default_terminal_height",
        deserialize_with = "deserialize_terminal_height"
    )]
    pub terminal_height: u16,
    /// Whether to run the pre-flight checks before every injection.
    pub auto_preflight_before_inject: bool,
    /// The built-in MCP server (endpoint, port, auth, and token).
    #[serde(default)]
    pub mcp: McpSettings,
    /// Where sessions connect: a USB serial, or a remote host and its token.
    #[serde(default)]
    pub connection: ConnectionSettings,
    /// Where session output is also written to disk.
    #[serde(default)]
    pub logging: LoggingSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            toolchain: ToolchainSettings::default(),
            managed_dir: String::new(),
            mirror_base_url: DEFAULT_MIRROR_BASE_URL.to_owned(),
            proxy_url: String::new(),
            theme: Theme::Dark,
            terminal_height: DEFAULT_TERMINAL_HEIGHT,
            auto_preflight_before_inject: false,
            mcp: McpSettings::default(),
            connection: ConnectionSettings::default(),
            logging: LoggingSettings::default(),
        }
    }
}

impl Settings {
    /// Trims, fills, and clamps values a caller may have set directly.
    fn normalize(&mut self) {
        self.toolchain.adb_override = normalized_override(self.toolchain.adb_override.take());
        self.toolchain.frida_override = normalized_override(self.toolchain.frida_override.take());
        self.managed_dir = self.managed_dir.trim().to_owned();
        self.mirror_base_url = self.mirror_base_url.trim().to_owned();
        if self.mirror_base_url.is_empty() {
            self.mirror_base_url = DEFAULT_MIRROR_BASE_URL.to_owned();
        }
        self.proxy_url = self.proxy_url.trim().to_owned();
        self.terminal_height = clamp_terminal_height(i64::from(self.terminal_height));
        self.mcp.normalize();
        self.connection.normalize();
        self.logging.normalize();
    }
}

/// Application preferences, persisted in `settings.json`.
///
/// Reading never writes: a missing file yields [`Settings::default`], so a first
/// launch touches the disk only when the user changes a preference.
#[derive(Debug)]
pub struct SettingsStore {
    file: AtomicFile,
    state: Mutex<Settings>,
}

impl SettingsStore {
    /// Opens the settings store under the platform's configuration directory.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the directory cannot be located,
    /// [`ErrorCode::StorageCorrupt`] when the file cannot be read.
    pub fn open(platform: Arc<dyn Platform>) -> Result<Self, AppError> {
        let path = platform.config_dir()?.join(SETTINGS_FILE);
        let file = AtomicFile::new(path, platform);
        let state = load_document(&file, decode_settings, Settings::default)?;

        Ok(Self {
            file,
            state: Mutex::new(state),
        })
    }

    /// The file this store owns.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// The current preferences, with defaults applied for everything unset.
    #[must_use]
    pub fn get(&self) -> Settings {
        lock(&self.state).clone()
    }

    /// The value [`SettingsStore::save`] would store, without touching the file.
    ///
    /// A caller that must validate a derived setting — the proxy the resolver
    /// builds its client from — has to check the normalised value, not the raw
    /// one it was handed, or it validates a value that would never be stored.
    #[must_use]
    pub fn preview(&self, settings: &Settings) -> Settings {
        let mut normalized = settings.clone();
        normalized.normalize();

        normalized
    }

    /// Replaces the preferences and returns what was stored.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the document cannot be written.
    pub fn save(&self, settings: &Settings) -> Result<Settings, AppError> {
        let mut normalized = settings.clone();
        normalized.normalize();

        let mut state = lock(&self.state);
        commit_document(&self.file, &mut *state, normalized.clone())?;
        Ok(normalized)
    }
}

fn decode_settings(bytes: &[u8]) -> Result<Settings, Rejected> {
    let mut settings: Settings =
        serde_json::from_slice(bytes).map_err(|error| Rejected::Corrupt(error.to_string()))?;
    settings.normalize();
    Ok(settings)
}

fn default_terminal_height() -> u16 {
    DEFAULT_TERMINAL_HEIGHT
}

fn deserialize_terminal_height<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<u16, D::Error> {
    let raw = Option::<i64>::deserialize(deserializer)?;
    Ok(clamp_terminal_height(
        raw.unwrap_or(i64::from(DEFAULT_TERMINAL_HEIGHT)),
    ))
}

fn clamp_terminal_height(height: i64) -> u16 {
    let bounded = height.clamp(
        i64::from(MIN_TERMINAL_HEIGHT),
        i64::from(MAX_TERMINAL_HEIGHT),
    );
    u16::try_from(bounded).unwrap_or(DEFAULT_TERMINAL_HEIGHT)
}

fn normalized_override(path: Option<String>) -> Option<String> {
    path.map(|path| path.trim().to_owned())
        .filter(|path| !path.is_empty())
}

/// A script the user saved locally.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalScript {
    /// Stable identifier, generated on first save.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: String,
    /// Normalised tags: trimmed, `#`-stripped, unique, at most [`MAX_TAGS`].
    #[serde(default, deserialize_with = "null_as_default")]
    pub tags: Vec<String>,
    /// Whether the script is pinned to the top of the library.
    #[serde(default)]
    pub favorite: bool,
    /// Script source, capped at [`MAX_SCRIPT_BYTES`].
    pub source: String,
    /// Where the source came from: `local`, `imported`, `codeshare`, `hub`.
    #[serde(default)]
    pub origin: String,
    /// Creation time, RFC 3339 in UTC.
    #[serde(default)]
    pub created_at: String,
    /// Last modification time, RFC 3339 in UTC.
    #[serde(default)]
    pub updated_at: String,
    /// Last run, RFC 3339 in UTC; empty until the script is used.
    #[serde(default)]
    pub last_used_at: String,
}

/// The editable half of a [`LocalScript`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptSaveRequest {
    /// Existing script to replace; empty creates a new one.
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub origin: String,
}

/// A script read from disk, ready to be saved into the library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedScript {
    /// File name the source came from.
    pub name: String,
    /// Decoded UTF-8 source.
    pub source: String,
    /// Size of the decoded source in bytes.
    pub size_bytes: usize,
    /// Origin marker stored with the script (`imported`).
    pub origin: String,
}

/// The on-disk shape of `scripts.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScriptsDocument {
    #[serde(default = "schema_version")]
    version: u32,
    #[serde(default, deserialize_with = "null_as_default")]
    scripts: Vec<LocalScript>,
}

impl ScriptsDocument {
    fn empty() -> Self {
        Self {
            version: SCHEMA_VERSION,
            scripts: Vec::new(),
        }
    }
}

/// The local script library, persisted in `scripts.json`.
#[derive(Debug)]
pub struct LocalScriptStore {
    file: AtomicFile,
    clock: Clock,
    state: Mutex<ScriptsDocument>,
}

impl LocalScriptStore {
    /// Opens the local script library under the platform's configuration
    /// directory.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the directory cannot be located,
    /// [`ErrorCode::StorageCorrupt`] when the file cannot be read.
    pub fn open(platform: Arc<dyn Platform>) -> Result<Self, AppError> {
        let path = platform.config_dir()?.join(SCRIPTS_FILE);
        let file = AtomicFile::new(path, platform);
        let state = load_document(&file, decode_scripts, ScriptsDocument::empty)?;

        Ok(Self {
            file,
            clock: Clock::system(),
            state: Mutex::new(state),
        })
    }

    /// The file this store owns.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// Replaces the clock, so tests can make ordering deterministic.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> DateTime<Utc> + Send + Sync + 'static) -> Self {
        self.clock = Clock(Arc::new(clock));
        self
    }

    /// Scripts ordered by favourite, then most recent use, then most recent edit.
    #[must_use]
    pub fn list(&self) -> Vec<LocalScript> {
        let mut scripts = lock(&self.state).scripts.clone();
        scripts.sort_by(|left, right| {
            right
                .favorite
                .cmp(&left.favorite)
                .then_with(|| right.last_used_at.cmp(&left.last_used_at))
                .then_with(|| right.updated_at.cmp(&left.updated_at))
                .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
                .then_with(|| left.id.cmp(&right.id))
        });
        scripts
    }

    /// Creates or replaces a script.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a blank name or source, or a source over
    /// [`MAX_SCRIPT_BYTES`]; [`ErrorCode::Internal`] when `id` names no stored
    /// script; [`ErrorCode::StorageIo`] on a failed write.
    pub fn save(&self, request: ScriptSaveRequest) -> Result<LocalScript, AppError> {
        let name = request.name.trim().to_owned();
        if name.is_empty() {
            return Err(invalid_input("A script name is required"));
        }
        // Trailing whitespace carries no meaning and would make the stored
        // document churn on every save; leading indentation is kept because a
        // template's first line can be indented on purpose.
        let source = request.source.trim_end().to_owned();
        if source.trim().is_empty() {
            return Err(invalid_input("A script source is required"));
        }
        if source.len() > MAX_SCRIPT_BYTES {
            return Err(invalid_input(format!(
                "The script source is too large: {} bytes, the limit is 2 MiB",
                source.len()
            )));
        }
        let origin = if request.origin.trim().is_empty() {
            "local".to_owned()
        } else {
            request.origin.trim().to_owned()
        };
        let tags = normalize_tags(&request.tags);

        let mut state = lock(&self.state);
        let now = self.timestamp();
        let mut saved = LocalScript {
            id: request.id.trim().to_owned(),
            name,
            description: request.description.trim().to_owned(),
            tags,
            favorite: request.favorite,
            source,
            origin,
            created_at: now.clone(),
            updated_at: now,
            last_used_at: String::new(),
        };
        if saved.id.is_empty() {
            saved.id = new_id();
        }

        let mut next = state.clone();
        match next.scripts.iter().position(|script| script.id == saved.id) {
            Some(index) => {
                saved.created_at = next.scripts[index].created_at.clone();
                saved.last_used_at = next.scripts[index].last_used_at.clone();
                next.scripts[index] = saved.clone();
            }
            None => {
                if !request.id.trim().is_empty() {
                    return Err(script_not_found(saved.id.as_str()));
                }
                next.scripts.push(saved.clone());
            }
        }

        commit_scripts(&self.file, &mut state, next)?;
        Ok(saved)
    }

    /// Removes a script.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a blank id, [`ErrorCode::Internal`] when
    /// no script carries it.
    pub fn delete(&self, id: &str) -> Result<(), AppError> {
        let id = require_id(id, "script")?;
        let mut state = lock(&self.state);
        if !state.scripts.iter().any(|script| script.id == id) {
            return Err(script_not_found(id));
        }

        let mut next = state.clone();
        next.scripts.retain(|script| script.id != id);
        commit_scripts(&self.file, &mut state, next)
    }

    /// Records a run. A blank or unknown id is a no-op: a script can be deleted
    /// while its session is still starting.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the document cannot be written.
    pub fn record_run(&self, id: &str) -> Result<(), AppError> {
        let id = id.trim();
        if id.is_empty() {
            return Ok(());
        }

        let mut state = lock(&self.state);
        if !state.scripts.iter().any(|script| script.id == id) {
            return Ok(());
        }

        let now = self.timestamp();
        let mut next = state.clone();
        if let Some(script) = next.scripts.iter_mut().find(|script| script.id == id) {
            script.last_used_at = now;
        }
        commit_scripts(&self.file, &mut state, next)
    }

    /// Reads a script file the user picked, without saving it.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] when the path is not a regular file, holds
    /// something other than UTF-8, or is larger than [`MAX_SCRIPT_BYTES`];
    /// [`ErrorCode::StorageIo`] when it cannot be read.
    pub fn import_file(&self, path: &Path) -> Result<ImportedScript, AppError> {
        let metadata =
            fs::metadata(path).map_err(|error| io_error("inspect the script file", &error))?;
        if !metadata.is_file() {
            return Err(invalid_input(format!(
                "{} is not a regular file",
                display_name(path)
            )));
        }
        let limit = u64::try_from(MAX_SCRIPT_BYTES).unwrap_or(u64::MAX);
        if metadata.len() > limit {
            return Err(invalid_input(format!(
                "{} is too large: {} bytes, the limit is 2 MiB",
                display_name(path),
                metadata.len()
            )));
        }

        // Bounded even when the file grows after the metadata check, or lies
        // about its size: at most one byte past the limit is ever held.
        let file =
            fs::File::open(path).map_err(|error| io_error("open the script file", &error))?;
        let mut bytes = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|error| io_error("read the script file", &error))?;
        if bytes.len() > MAX_SCRIPT_BYTES {
            return Err(invalid_input(format!(
                "{} grew past the 2 MiB script limit while being read",
                display_name(path)
            )));
        }

        let size_bytes = bytes.len();
        let source = String::from_utf8(bytes).map_err(|_| {
            invalid_input(format!(
                "{} is not valid UTF-8, so it cannot be a Frida script",
                display_name(path)
            ))
        })?;

        Ok(ImportedScript {
            name: display_name(path),
            source,
            size_bytes,
            origin: "imported".to_owned(),
        })
    }

    fn timestamp(&self) -> String {
        format_timestamp(self.clock.now())
    }
}

/// Writes a staged script document and adopts it only when the write succeeded.
fn commit_scripts(
    file: &AtomicFile,
    state: &mut ScriptsDocument,
    mut next: ScriptsDocument,
) -> Result<(), AppError> {
    next.version = SCHEMA_VERSION;
    commit_document(file, state, next)
}

/// Reads `scripts.json`, accepting the bare array v1.0.9 wrote.
fn decode_scripts(bytes: &[u8]) -> Result<ScriptsDocument, Rejected> {
    let (version, scripts) = match serde_json::from_slice::<ScriptsDocument>(bytes) {
        Ok(document) => (document.version, document.scripts),
        Err(document_error) => match serde_json::from_slice::<Vec<LocalScript>>(bytes) {
            Ok(scripts) => (SCHEMA_VERSION, scripts),
            Err(_) => return Err(Rejected::Corrupt(document_error.to_string())),
        },
    };

    if version != SCHEMA_VERSION {
        return Err(Rejected::UnsupportedSchema {
            found: version,
            supported: SCHEMA_VERSION,
        });
    }

    let mut seen = BTreeSet::new();
    for script in &scripts {
        if script.id.trim().is_empty() {
            return Err(Rejected::Corrupt("a script is missing its id".to_owned()));
        }
        if !seen.insert(script.id.clone()) {
            return Err(Rejected::Corrupt(format!(
                "duplicate script id: {}",
                script.id
            )));
        }
    }

    Ok(normalize_scripts(scripts))
}

fn normalize_scripts(scripts: Vec<LocalScript>) -> ScriptsDocument {
    ScriptsDocument {
        version: SCHEMA_VERSION,
        scripts: scripts
            .into_iter()
            .map(|mut script| {
                script.tags = normalize_tags(&script.tags);
                script
            })
            .collect(),
    }
}

/// Trims, `#`-strips, de-duplicates, and caps a tag list.
fn normalize_tags(tags: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::new();

    for tag in tags {
        let tag = tag.trim().trim_start_matches('#').trim();
        if tag.is_empty() || !seen.insert(tag.to_lowercase()) {
            continue;
        }
        normalized.push(tag.to_owned());
        if normalized.len() >= MAX_TAGS {
            break;
        }
    }

    normalized
}

/// Whether a reviewed CodeShare source still matches the stored fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    /// Never reviewed: running it must ask for review first.
    New,
    /// Reviewed and unchanged.
    Trusted,
    /// Reviewed before, but the source changed since.
    Changed,
}

/// SHA-256 fingerprints of reviewed CodeShare projects.
#[derive(Debug)]
pub struct TrustStore {
    file: AtomicFile,
    state: Mutex<BTreeMap<String, String>>,
}

impl TrustStore {
    /// Opens the trust store under the platform's configuration directory.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::StorageIo`] when the directory cannot be located,
    /// [`ErrorCode::StorageCorrupt`] when the file cannot be read.
    pub fn open(platform: Arc<dyn Platform>) -> Result<Self, AppError> {
        let path = platform.config_dir()?.join(TRUST_FILE);
        let file = AtomicFile::new(path, platform);
        let state = load_document(&file, decode_trust, BTreeMap::new)?;

        Ok(Self {
            file,
            state: Mutex::new(state),
        })
    }

    /// The file this store owns.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// The fingerprint last trusted for `reference`, if any.
    #[must_use]
    pub fn get(&self, reference: &str) -> Option<String> {
        let reference = normalize_reference(reference)?;
        lock(&self.state).get(&reference).cloned()
    }

    /// Records that the user reviewed `reference` at `fingerprint`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a malformed reference or fingerprint,
    /// [`ErrorCode::StorageIo`] when the document cannot be written.
    pub fn set(&self, reference: &str, fingerprint: &str) -> Result<(), AppError> {
        let reference = require_reference(reference)?;
        let fingerprint = require_fingerprint(fingerprint)?;

        let mut state = lock(&self.state);
        let mut next = state.clone();
        next.insert(reference, fingerprint);
        commit_document(&self.file, &mut *state, next)
    }

    /// Compares `fingerprint` with what was trusted for `reference`.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::ParamsInvalid`] for a malformed reference or fingerprint.
    pub fn verify(&self, reference: &str, fingerprint: &str) -> Result<TrustState, AppError> {
        let reference = require_reference(reference)?;
        let fingerprint = require_fingerprint(fingerprint)?;

        let state = lock(&self.state);
        Ok(match state.get(&reference) {
            None => TrustState::New,
            Some(trusted) if *trusted == fingerprint => TrustState::Trusted,
            Some(_) => TrustState::Changed,
        })
    }
}

fn decode_trust(bytes: &[u8]) -> Result<BTreeMap<String, String>, Rejected> {
    serde_json::from_slice(bytes).map_err(|error| Rejected::Corrupt(error.to_string()))
}

/// Normalises a CodeShare reference to the `author/project` key.
fn normalize_reference(reference: &str) -> Option<String> {
    let reference = reference.trim();
    let reference = reference.strip_prefix('@').unwrap_or(reference);
    let reference = reference.trim_matches('/');

    let mut parts = reference.split('/');
    let (Some(owner), Some(project), None) = (parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let valid = |part: &str| {
        !part.is_empty()
            && part.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '-')
            })
    };
    if !valid(owner) || !valid(project) {
        return None;
    }

    Some(format!("{owner}/{project}"))
}

fn require_reference(reference: &str) -> Result<String, AppError> {
    normalize_reference(reference).ok_or_else(|| {
        invalid_input(format!(
            "Invalid CodeShare reference {reference:?}: expected author/project"
        ))
    })
}

fn require_fingerprint(fingerprint: &str) -> Result<String, AppError> {
    let fingerprint = fingerprint.trim().to_ascii_lowercase();
    let valid = fingerprint.len() == 64 && fingerprint.chars().all(|c| c.is_ascii_hexdigit());
    if valid {
        Ok(fingerprint)
    } else {
        Err(invalid_input(
            "Invalid CodeShare fingerprint: expected 64 hexadecimal characters",
        ))
    }
}

/// Reads `null` as the field's default, so an explicit null is not corruption.
fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn schema_version() -> u32 {
    SCHEMA_VERSION
}

fn format_timestamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn new_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let sequence = ID_SEQ.fetch_add(1, Ordering::Relaxed);

    format!(
        "{:016x}{:08x}{:04x}",
        nanos as u64,
        std::process::id(),
        sequence & 0xffff
    )
}

/// Locks a store. A poisoned lock is taken over rather than panicking: the
/// document is replaced wholesale on the next write, and a dead IPC call must
/// not take the whole workbench with it.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn remove_if_present(path: &Path) -> Result<(), AppError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("remove a stale recovery copy", &error)),
    }
}

/// The file name, or a neutral description when the path has none.
///
/// Messages and `detail` text only ever carry this, never a directory, so a
/// home path or a username cannot reach the webview or an exported bundle.
fn display_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || "the selected file".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn require_id<'a>(id: &'a str, kind: &str) -> Result<&'a str, AppError> {
    let id = id.trim();
    if id.is_empty() {
        Err(invalid_input(format!("A {kind} id is required")))
    } else {
        Ok(id)
    }
}

fn profile_not_found(id: &str) -> AppError {
    AppError::new(ErrorCode::Internal, format!("Profile {id} does not exist"))
}

fn script_not_found(id: &str) -> AppError {
    AppError::new(ErrorCode::Internal, format!("Script {id} does not exist"))
}

/// A request the store refuses: the caller sent something out of bounds.
fn invalid_input(message: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::ParamsInvalid, message)
}

fn storage_io(message: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::StorageIo, message)
}

fn io_error(action: impl fmt::Display, error: &std::io::Error) -> AppError {
    storage_io(format!("Failed to {action}: {error}"))
}

fn storage_corrupt(message: impl Into<String>) -> AppError {
    AppError::new(ErrorCode::StorageCorrupt, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::fake::FakePlatform;
    use crate::platform::APP_DIR_NAME;
    use serde_json::{json, Value};

    /// A fake platform and its isolated configuration directory.
    fn storage_root() -> (Arc<dyn Platform>, PathBuf) {
        let fake = FakePlatform::new();
        let config = fake.config_dir().expect("config dir");
        (Arc::new(fake), config)
    }

    /// A clock that yields the given timestamps in order, then repeats the last.
    fn stepping_clock(stamps: &[&'static str]) -> impl Fn() -> DateTime<Utc> + Send + Sync {
        let stamps: Vec<DateTime<Utc>> = stamps
            .iter()
            .map(|stamp| stamp.parse().expect("a valid RFC 3339 timestamp"))
            .collect();
        let cursor = Mutex::new(0_usize);

        move || {
            let mut index = lock(&cursor);
            let stamp = stamps
                .get(*index)
                .copied()
                .or_else(|| stamps.last().copied())
                .unwrap_or_else(Utc::now);
            *index = index.saturating_add(1).min(stamps.len().saturating_sub(1));
            stamp
        }
    }

    fn request(name: &str) -> ProfileSaveRequest {
        ProfileSaveRequest {
            name: name.to_owned(),
            target: "com.example.app".to_owned(),
            ..ProfileSaveRequest::default()
        }
    }

    fn entries(directory: &Path) -> BTreeSet<String> {
        fs::read_dir(directory)
            .expect("the directory is readable")
            .map(|entry| {
                entry
                    .expect("a readable entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }

    fn quarantined(directory: &Path) -> Vec<String> {
        entries(directory)
            .into_iter()
            .filter(|name| name.contains(".corrupt-"))
            .collect()
    }

    // ---- atomic write primitive ------------------------------------------

    #[test]
    fn a_write_leaves_no_temporary_file_behind() {
        let (platform, config) = storage_root();
        let store = SettingsStore::open(platform).expect("opens");

        store.save(&Settings::default()).expect("first save");
        store.save(&Settings::default()).expect("second save");

        assert_eq!(
            entries(&config),
            BTreeSet::from([SETTINGS_FILE.to_owned()]),
            "the temp file and the staged copy must both be gone after the second write"
        );
    }

    #[test]
    fn a_truncated_document_is_quarantined_like_any_other_corruption() {
        let (platform, config) = storage_root();
        let truncated = "{\"version\":1,\"profiles\":[{\"id\":";
        fs::write(config.join(PROFILES_FILE), truncated).expect("the truncated file is written");

        let keep = Arc::clone(&platform);
        let error = ProfileStore::open(platform).expect_err("a truncated document is corrupt");

        assert_eq!(error.code, ErrorCode::StorageCorrupt);
        assert!(error.detail.is_some(), "the reason belongs in the detail");
        let kept = quarantined(&config);
        assert_eq!(kept.len(), 1);
        assert_eq!(
            fs::read_to_string(config.join(&kept[0])).expect("the quarantine is readable"),
            truncated
        );
        assert_redacted_detail(&error, &kept[0], &config);
        drop(keep);
    }

    /// `detail` names the quarantine file and never the directory it lives in.
    fn assert_redacted_detail(error: &AppError, quarantine: &str, config: &Path) {
        let detail = error
            .detail
            .as_deref()
            .expect("a detail explains the failure");

        assert!(
            detail.contains(quarantine),
            "the detail must name the quarantine file {quarantine:?}: {detail:?}"
        );
        let directory = config.display().to_string();
        assert!(
            !detail.contains(&directory),
            "the detail must not leak the host path {directory:?}: {detail:?}"
        );
        // The whole envelope crosses IPC and lands in exported bundles, so no
        // field may carry the directory either.
        let wire = serde_json::to_string(error).expect("the error serialises");
        assert!(
            !wire.contains(&directory),
            "no field may leak the host path {directory:?}: {wire}"
        );
        assert!(
            !error.message.contains(quarantine),
            "the user-facing message names the document, not its quarantine copy"
        );
    }

    #[test]
    fn a_corrupt_staged_copy_of_a_missing_primary_is_quarantined() {
        let (platform, config) = storage_root();
        let previous = format!("{PROFILES_FILE}.previous");
        let broken = "{\"version\":1,\"profiles\":[";
        fs::write(config.join(&previous), broken).expect("the staged copy is written");

        let keep = Arc::clone(&platform);
        let error = ProfileStore::open(platform).expect_err("a corrupt staged copy is corrupt");

        assert_eq!(error.code, ErrorCode::StorageCorrupt);
        assert!(
            !config.join(&previous).exists(),
            "the copy that was actually read is the one moved aside"
        );
        assert!(
            !config.join(PROFILES_FILE).exists(),
            "a corrupt staged copy must never be promoted into place"
        );
        let kept = quarantined(&config);
        assert_eq!(kept.len(), 1, "expected one quarantine file: {kept:?}");
        assert!(
            kept[0].starts_with(&format!("{previous}.corrupt-")),
            "the staged copy keeps its identity in the quarantine name: {kept:?}"
        );
        assert_eq!(
            fs::read_to_string(config.join(&kept[0])).expect("the quarantine is readable"),
            broken
        );
        assert_redacted_detail(&error, &kept[0], &config);
        drop(keep);
    }

    #[test]
    fn a_failed_write_leaves_the_in_memory_document_untouched() {
        let (platform, config) = storage_root();
        let store = ProfileStore::open(Arc::clone(&platform)).expect("opens");
        let saved = store.save(request("Keeper")).expect("saves");
        let before = store.list();

        // A directory that is now a file: every write fails before it can
        // commit, which is exactly the state a full or locked disk produces.
        fs::remove_dir_all(&config).expect("the config directory is removed");
        fs::write(&config, b"not a directory").expect("a file takes its place");

        let error = store
            .save(request("Rejected"))
            .expect_err("the write fails");

        assert_eq!(error.code, ErrorCode::StorageIo);
        assert_eq!(
            store.list(),
            before,
            "a rejected write must not appear in memory"
        );
        assert_eq!(
            store
                .get(&saved.id)
                .expect("the stored profile survives")
                .name,
            "Keeper"
        );
        assert_eq!(store.last().expect("last-run reads"), None);
    }

    #[test]
    fn a_missing_primary_file_is_restored_from_the_staged_copy() {
        let (platform, config) = storage_root();
        let settings = Settings {
            terminal_height: 300,
            ..Settings::default()
        };
        let written = {
            let store = SettingsStore::open(Arc::clone(&platform)).expect("opens");
            store.save(&settings).expect("saves")
        };

        // Exactly the crash window: the old file was staged, the rename into
        // place never happened.
        fs::rename(
            config.join(SETTINGS_FILE),
            config.join(format!("{SETTINGS_FILE}.previous")),
        )
        .expect("the crash state is reproducible");

        let reopened = SettingsStore::open(platform).expect("recovers");

        assert_eq!(reopened.get(), written);
        assert!(
            config.join(SETTINGS_FILE).is_file(),
            "the staged copy must be restored, not merely read"
        );
    }

    #[test]
    fn corrupt_json_is_quarantined_and_reported() {
        let (platform, config) = storage_root();
        let corrupt = "{ this is not json";
        fs::write(config.join(PROFILES_FILE), corrupt).expect("the corrupt file is written");

        // The store takes ownership of the platform, so the fake root outlives
        // this assertion only because a handle is kept here.
        let keep = Arc::clone(&platform);
        let error = ProfileStore::open(platform).expect_err("corrupt document");

        assert_eq!(error.code, ErrorCode::StorageCorrupt);
        assert!(
            !config.join(PROFILES_FILE).exists(),
            "the unreadable file must be moved aside, not silently overwritten"
        );
        let kept = quarantined(&config);
        assert_eq!(kept.len(), 1, "expected one quarantine file: {kept:?}");
        assert_eq!(
            fs::read_to_string(config.join(&kept[0])).expect("the quarantine is readable"),
            corrupt,
            "the preserved bytes must be exactly what the user had"
        );
        assert_redacted_detail(&error, &kept[0], &config);
        drop(keep);
    }

    #[test]
    fn a_newer_schema_is_reported_without_being_destroyed() {
        let (platform, config) = storage_root();
        let path = config.join(PROFILES_FILE);
        let stored = json!({
            "version": SCHEMA_VERSION + 1,
            "lastProfileID": "",
            "profiles": [],
        })
        .to_string();
        fs::write(&path, &stored).expect("the future file is written");

        let keep = Arc::clone(&platform);
        let error = ProfileStore::open(platform).expect_err("future schema");

        assert_eq!(error.code, ErrorCode::StorageCorrupt);
        assert_eq!(
            fs::read_to_string(&path).expect("the file survives"),
            stored,
            "a future build's data must be left untouched"
        );
        assert!(quarantined(&config).is_empty());
        drop(keep);
    }

    #[cfg(unix)]
    #[test]
    fn stored_documents_are_readable_only_by_their_owner() {
        use std::os::unix::fs::PermissionsExt;

        let (platform, config) = storage_root();
        let store = SettingsStore::open(platform).expect("opens");
        store.save(&Settings::default()).expect("saves");

        let mode = fs::metadata(config.join(SETTINGS_FILE))
            .expect("the file exists")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // ---- profile store ---------------------------------------------------

    #[test]
    fn profiles_round_trip_through_disk() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(Arc::clone(&platform)).expect("opens");
        let saved = store.save(request("Inspect login")).expect("saves");

        assert_eq!(saved.mode, "attach");
        assert_eq!(saved.target_kind, "name");
        assert_eq!(saved.server_path, DEFAULT_SERVER_PATH);
        assert_eq!(saved.target, "com.example.app");
        assert_eq!(
            saved.package_name, "",
            "an attach-by-name profile does not invent a package name"
        );
        assert!(!saved.id.is_empty());

        let reopened = ProfileStore::open(platform).expect("reopens");
        let listed = reopened.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], saved);
    }

    #[test]
    fn a_profile_extra_args_list_round_trips_trimmed_and_bounded() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(Arc::clone(&platform)).expect("opens");
        let mut over_long = "--codeshare=".to_owned();
        over_long.push_str(&"x".repeat(MAX_EXTRA_ARG_CHARS + 40));
        let mut extra = vec!["  --runtime=v8 ".to_owned(), "   ".to_owned(), over_long];
        extra.extend((0..MAX_PROFILE_EXTRA_ARGS + 5).map(|index| format!("--flag-{index}")));

        let saved = store
            .save(ProfileSaveRequest {
                extra_args: extra,
                ..request("With flags")
            })
            .expect("saves");

        assert_eq!(saved.extra_args[0], "--runtime=v8");
        assert_eq!(
            saved.extra_args[1].chars().count(),
            MAX_EXTRA_ARG_CHARS,
            "one over-long flag is bounded rather than carried whole"
        );
        assert_eq!(
            saved.extra_args.len(),
            MAX_PROFILE_EXTRA_ARGS,
            "the list is bounded, never refused"
        );
        assert!(saved
            .extra_args
            .iter()
            .all(|argument| !argument.trim().is_empty()));

        let reopened = ProfileStore::open(platform).expect("reopens");
        assert_eq!(reopened.list()[0], saved, "the file carries the flags");
    }

    #[test]
    fn a_profiles_file_written_before_extra_args_existed_still_loads() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(PROFILES_FILE),
            json!({
                "version": SCHEMA_VERSION,
                "lastProfileID": "",
                "profiles": [{
                    "id": "p-1",
                    "name": "Older profile",
                    "target": "com.example.app",
                    "mode": "attach",
                    "targetKind": "name",
                }],
            })
            .to_string(),
        )
        .expect("the older file is written");

        let store = ProfileStore::open(platform).expect("an older file is not corrupt");
        let profiles = store.list();

        assert_eq!(profiles.len(), 1);
        assert!(
            profiles[0].extra_args.is_empty(),
            "an absent list defaults to no flags"
        );
    }

    #[test]
    fn profile_defaults_cover_name_mode_and_spawn_targets() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform).expect("opens");

        let unnamed = store
            .save(ProfileSaveRequest {
                script_name: "hook.js".to_owned(),
                ..ProfileSaveRequest::default()
            })
            .expect("saves");
        assert_eq!(unnamed.name, "hook.js");

        let spawn = store
            .save(ProfileSaveRequest {
                mode: "spawn".to_owned(),
                target: "com.example.game".to_owned(),
                target_kind: "pid".to_owned(),
                ..ProfileSaveRequest::default()
            })
            .expect("saves");
        assert_eq!(spawn.mode, "spawn");
        assert_eq!(spawn.target_kind, "package", "spawn targets a package");
        assert_eq!(spawn.package_name, "com.example.game");

        let untitled = store
            .save(ProfileSaveRequest::default())
            .expect("saves an empty request");
        assert_eq!(untitled.name, "Untitled profile");
    }

    #[test]
    fn profiles_are_ordered_by_run_then_edit_then_name() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform)
            .expect("opens")
            .with_clock(stepping_clock(&[
                "2024-01-01T00:00:00Z",
                "2024-01-01T01:00:00Z",
                "2024-01-01T02:00:00Z",
                "2024-01-01T03:00:00Z",
                "2024-01-01T04:00:00Z",
            ]));

        let alpha = store.save(request("Alpha")).expect("saves");
        let beta = store.save(request("Beta")).expect("saves");
        let gamma = store.save(request("Gamma")).expect("saves");

        assert_eq!(
            store
                .list()
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            [gamma.id.as_str(), beta.id.as_str(), alpha.id.as_str()],
            "most recently edited first while nothing has run"
        );

        let marked = store.mark_run(&alpha.id).expect("marks a run");
        assert_eq!(marked.last_run_at, "2024-01-01T03:00:00.000Z");
        assert_eq!(
            store.list()[0].id,
            alpha.id,
            "the last-run profile sorts first"
        );

        let delta = store.save(request("Delta")).expect("saves");
        assert_eq!(
            store
                .list()
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            [
                alpha.id.as_str(),
                delta.id.as_str(),
                gamma.id.as_str(),
                beta.id.as_str()
            ]
        );
    }

    #[test]
    fn created_at_and_last_run_survive_an_edit() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform)
            .expect("opens")
            .with_clock(stepping_clock(&[
                "2024-01-01T00:00:00Z",
                "2024-01-02T00:00:00Z",
                "2024-01-03T00:00:00Z",
            ]));

        let saved = store.save(request("Alpha")).expect("saves");
        let marked = store.mark_run(&saved.id).expect("marks a run");
        let edited = store
            .save(ProfileSaveRequest {
                id: saved.id.clone(),
                name: "Alpha edited".to_owned(),
                ..request("ignored")
            })
            .expect("updates");

        assert_eq!(edited.created_at, saved.created_at);
        assert_eq!(edited.last_run_at, marked.last_run_at);
        assert_eq!(edited.updated_at, "2024-01-03T00:00:00.000Z");
    }

    #[test]
    fn get_delete_and_last_track_the_last_run_pointer() {
        let (platform, config) = storage_root();
        let store = ProfileStore::open(Arc::clone(&platform)).expect("opens");
        let saved = store.save(request("Alpha")).expect("saves");

        assert_eq!(store.get(&saved.id).expect("gets"), saved);
        assert_eq!(store.last().expect("reads"), None);

        store.mark_run(&saved.id).expect("marks a run");
        assert_eq!(
            store.last().expect("reads").map(|profile| profile.id),
            Some(saved.id.clone())
        );

        store.delete(&saved.id).expect("deletes");
        assert!(store.list().is_empty());
        assert_eq!(store.last().expect("reads"), None);

        let stored: Value =
            serde_json::from_slice(&fs::read(config.join(PROFILES_FILE)).expect("the file exists"))
                .expect("valid json");
        assert_eq!(stored["lastProfileID"], json!(""));
    }

    #[test]
    fn a_stale_last_profile_pointer_is_repaired() {
        let (platform, config) = storage_root();
        let path = config.join(PROFILES_FILE);
        fs::write(
            &path,
            json!({
                "version": SCHEMA_VERSION,
                "lastProfileID": "ghost",
                "profiles": [{"id": "keeper", "name": "Keeper", "scriptSource": "1;"}],
            })
            .to_string(),
        )
        .expect("the hand-edited file is written");

        let store = ProfileStore::open(platform).expect("opens");
        assert_eq!(store.last().expect("repairs"), None);
        assert_eq!(store.list().len(), 1, "the repaired write keeps the data");

        let stored: Value =
            serde_json::from_slice(&fs::read(&path).expect("readable")).expect("valid json");
        assert_eq!(stored["lastProfileID"], json!(""));
        assert_eq!(stored["profiles"][0]["id"], json!("keeper"));
    }

    #[test]
    fn the_profile_limit_is_enforced() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform).expect("opens");

        for index in 0..MAX_PROFILES {
            store
                .save(request(&format!("Profile {index}")))
                .unwrap_or_else(|error| panic!("profile {index} must be accepted: {error}"));
        }

        let error = store.save(request("One too many")).expect_err("limit");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(
            error.message.contains(&MAX_PROFILES.to_string()),
            "{}",
            error.message
        );
        assert_eq!(store.list().len(), MAX_PROFILES);
    }

    #[test]
    fn the_script_source_limit_is_enforced() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform).expect("opens");

        let at_limit = "a".repeat(MAX_SCRIPT_BYTES);
        store
            .save(ProfileSaveRequest {
                script_source: at_limit,
                ..request("At the limit")
            })
            .expect("2 MiB is allowed");

        let error = store
            .save(ProfileSaveRequest {
                script_source: "a".repeat(MAX_SCRIPT_BYTES + 1),
                ..request("Over the limit")
            })
            .expect_err("oversized source");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(error.message.contains("2 MiB"), "{}", error.message);
    }

    #[test]
    fn the_variable_limits_are_enforced() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform).expect("opens");

        let variables: BTreeMap<String, String> = (0..MAX_VARIABLES)
            .map(|index| (format!("v{index}"), "1".to_owned()))
            .collect();
        store
            .save(ProfileSaveRequest {
                variables: variables.clone(),
                ..request("At the limit")
            })
            .expect("100 variables are allowed");

        let mut too_many = variables;
        too_many.insert("overflow".to_owned(), "1".to_owned());
        let error = store
            .save(ProfileSaveRequest {
                variables: too_many,
                ..request("Over the limit")
            })
            .expect_err("too many variables");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);

        let blank_key = store
            .save(ProfileSaveRequest {
                variables: BTreeMap::from([("  ".to_owned(), "1".to_owned())]),
                ..request("Blank key")
            })
            .expect_err("blank variable name");
        assert_eq!(blank_key.code, ErrorCode::ParamsInvalid);

        let large_value = store
            .save(ProfileSaveRequest {
                variables: BTreeMap::from([(
                    "v".to_owned(),
                    "x".repeat(MAX_VARIABLE_VALUE_BYTES + 1),
                )]),
                ..request("Large value")
            })
            .expect_err("oversized variable value");
        assert_eq!(large_value.code, ErrorCode::ParamsInvalid);
    }

    #[test]
    fn invalid_modes_and_target_kinds_are_rejected() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform).expect("opens");

        for invalid in ["detach", "spawn!"].iter() {
            let error = store
                .save(ProfileSaveRequest {
                    mode: (*invalid).to_owned(),
                    ..request("Bad mode")
                })
                .expect_err("bad mode");
            assert_eq!(error.code, ErrorCode::ParamsInvalid);
        }

        let error = store
            .save(ProfileSaveRequest {
                target_kind: "gadget".to_owned(),
                ..request("Bad target kind")
            })
            .expect_err("bad target kind");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    #[test]
    fn unknown_profile_ids_are_reported() {
        let (platform, _) = storage_root();
        let store = ProfileStore::open(platform).expect("opens");

        let get = store.get("ghost").expect_err("missing profile");
        assert!(get.message.contains("ghost"), "{}", get.message);

        let delete = store.delete("ghost").expect_err("missing profile");
        assert!(delete.message.contains("ghost"), "{}", delete.message);

        let mark = store.mark_run("ghost").expect_err("missing profile");
        assert!(mark.message.contains("ghost"), "{}", mark.message);

        let blank = store.get("   ").expect_err("blank id");
        assert_eq!(blank.code, ErrorCode::ParamsInvalid);
    }

    #[test]
    fn concurrent_saves_from_many_threads_all_land() {
        let (platform, _) = storage_root();
        let store = Arc::new(ProfileStore::open(Arc::clone(&platform)).expect("opens"));
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();

        for worker in 0..8 {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                for index in 0..5 {
                    store
                        .save(request(&format!("worker {worker} profile {index}")))
                        .expect("a concurrent save must succeed");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("no worker may panic");
        }

        let listed = store.list();
        assert_eq!(listed.len(), 40);
        assert_eq!(
            listed
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<BTreeSet<_>>()
                .len(),
            40,
            "every concurrent save must get its own id"
        );

        let reopened = ProfileStore::open(platform).expect("reopens");
        assert_eq!(
            reopened.list().len(),
            40,
            "the last write must contain every accepted save"
        );
    }

    // ---- settings store --------------------------------------------------

    #[test]
    fn settings_default_to_system_first_and_dark() {
        let (platform, _) = storage_root();
        let store = SettingsStore::open(platform).expect("opens");

        assert_eq!(store.get(), Settings::default());
        assert_eq!(store.get().theme, Theme::Dark);
        assert_eq!(store.get().terminal_height, DEFAULT_TERMINAL_HEIGHT);
        assert_eq!(store.get().mirror_base_url, DEFAULT_MIRROR_BASE_URL);
        assert!(store.get().managed_dir.is_empty());
        assert!(store.get().toolchain.adb_override.is_none());
        assert!(!store.get().auto_preflight_before_inject);
    }

    #[test]
    fn a_partial_settings_file_keeps_every_other_default() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SETTINGS_FILE),
            json!({
                "theme": "light",
                "terminalHeight": 300,
                "toolchain": {"adbOverride": " C:/tools/adb.exe "},
                "autoPreflightBeforeInject": true,
            })
            .to_string(),
        )
        .expect("the partial file is written");

        let store = SettingsStore::open(platform).expect("opens");
        let settings = store.get();

        assert_eq!(settings.theme, Theme::Light);
        assert_eq!(settings.terminal_height, 300);
        assert_eq!(
            settings.toolchain.adb_override.as_deref(),
            Some("C:/tools/adb.exe")
        );
        assert_eq!(settings.toolchain.override_for("frida"), None);
        assert!(settings.auto_preflight_before_inject);
        assert_eq!(settings.mirror_base_url, DEFAULT_MIRROR_BASE_URL);
        assert!(settings.proxy_url.is_empty());
    }

    #[test]
    fn settings_ignore_unknown_and_legacy_fields() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SETTINGS_FILE),
            json!({
                "autoCheckAppUpdates": false,
                "notifyWhenUpdateAvailable": false,
                "someFutureField": {"nested": true},
            })
            .to_string(),
        )
        .expect("the v1.0.9 file is written");

        let store = SettingsStore::open(platform).expect("a legacy file is not corruption");

        assert_eq!(store.get(), Settings::default());
    }

    #[test]
    fn a_settings_file_without_an_mcp_block_still_loads_and_gets_the_defaults() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SETTINGS_FILE),
            json!({"theme": "light", "terminalHeight": 300}).to_string(),
        )
        .expect("a pre-MCP settings file is written");

        let store = SettingsStore::open(platform).expect("an older file is not corruption");

        assert_eq!(store.get().mcp, McpSettings::default());
        assert!(store.get().mcp.enabled, "the server starts by default");
        assert_eq!(store.get().mcp.port, DEFAULT_MCP_PORT);
        assert!(
            store.get().mcp.auth_token.is_empty(),
            "defaults are deterministic: the token is minted by the caller"
        );
    }

    #[test]
    fn a_settings_file_without_a_connection_block_keeps_usb_mode() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SETTINGS_FILE),
            json!({"theme": "dark", "terminalHeight": 300}).to_string(),
        )
        .expect("a pre-remote settings file is written");

        let store = SettingsStore::open(platform).expect("an older file is not corruption");
        let connection = store.get().connection;

        assert_eq!(connection.mode, ConnectionMode::Usb);
        assert!(connection.remote_host.is_empty());
        assert!(connection.token.is_empty());
        assert_eq!(connection, ConnectionSettings::default());
    }

    #[test]
    fn a_remote_connection_round_trips_trimmed_and_without_control_characters() {
        let (platform, _) = storage_root();
        let platform_for_reopen = Arc::clone(&platform);
        let store = SettingsStore::open(platform).expect("opens");
        let settings = Settings {
            connection: ConnectionSettings {
                mode: ConnectionMode::Remote,
                remote_host: "  127.0.0.1:7891\u{0}\n ".to_owned(),
                token: "  s3cret\u{7}  ".to_owned(),
            },
            ..Settings::default()
        };

        let stored = store.save(&settings).expect("saves");

        assert_eq!(stored.connection.mode, ConnectionMode::Remote);
        assert_eq!(stored.connection.remote_host, "127.0.0.1:7891");
        assert_eq!(stored.connection.token, "s3cret");

        let reopened = SettingsStore::open(platform_for_reopen).expect("reopens");
        assert_eq!(reopened.get(), stored, "the stored value is the read value");
    }

    #[test]
    fn the_connection_block_is_camel_case_on_the_wire() {
        let encoded = serde_json::to_value(ConnectionSettings {
            mode: ConnectionMode::Remote,
            remote_host: "127.0.0.1:7891".to_owned(),
            token: "secret".to_owned(),
        })
        .expect("the block serialises");

        assert_eq!(
            encoded,
            json!({
                "mode": "remote",
                "remoteHost": "127.0.0.1:7891",
                "token": "secret",
            })
        );
        assert_eq!(
            serde_json::to_value(ConnectionMode::Usb).expect("the mode serialises"),
            json!("usb")
        );
        assert_eq!(ConnectionMode::Remote.as_str(), "remote");
    }

    #[test]
    fn a_request_endpoint_wins_and_a_saved_token_follows_only_its_own_host() {
        let saved = ConnectionSettings {
            mode: ConnectionMode::Remote,
            remote_host: "127.0.0.1:7891".to_owned(),
            token: "saved-token".to_owned(),
        };

        // No override: the saved remote endpoint and its token are the default.
        assert_eq!(
            saved.resolve(None, None),
            ResolvedConnection {
                remote_host: Some("127.0.0.1:7891".to_owned()),
                token: Some("saved-token".to_owned()),
                is_gadget: false,
            }
        );

        // An explicit endpoint wins, and inherits the token it belongs to.
        assert_eq!(
            saved.resolve(Some(" 127.0.0.1:7891 "), None),
            ResolvedConnection {
                remote_host: Some("127.0.0.1:7891".to_owned()),
                token: Some("saved-token".to_owned()),
                is_gadget: false,
            }
        );

        // A different endpoint never receives the saved secret.
        assert_eq!(
            saved.resolve(Some("10.0.0.5:27042"), None),
            ResolvedConnection {
                remote_host: Some("10.0.0.5:27042".to_owned()),
                token: None,
                is_gadget: false,
            }
        );

        // An explicit token wins over the saved one.
        assert_eq!(
            saved
                .resolve(Some("127.0.0.1:7891"), Some(" pasted "))
                .token,
            Some("pasted".to_owned())
        );

        // A USB save names no endpoint, so a request endpoint stands alone.
        let usb = ConnectionSettings::default();
        assert_eq!(usb.resolve(None, None), ResolvedConnection::usb());
        assert_eq!(
            usb.resolve(Some("127.0.0.1:7891"), None),
            ResolvedConnection {
                remote_host: Some("127.0.0.1:7891".to_owned()),
                token: None,
                is_gadget: false,
            }
        );
        assert!(!usb.resolve(None, None).is_remote());
    }

    #[test]
    fn gadget_mode_names_its_wire_value_and_its_defaults() {
        assert_eq!(ConnectionMode::Gadget.as_str(), "gadget");
        assert_eq!(
            serde_json::to_value(ConnectionMode::Gadget).expect("the mode serialises"),
            json!("gadget")
        );
        assert_eq!(DEFAULT_GADGET_HOST, "127.0.0.1:27042");
        assert_eq!(DEFAULT_GADGET_TARGET, "Gadget");
        assert_eq!(
            ConnectionMode::default(),
            ConnectionMode::Usb,
            "USB stays the default so an old settings.json keeps working"
        );
    }

    #[test]
    fn gadget_mode_resolves_the_default_endpoint_and_token() {
        let gadget = ConnectionSettings {
            mode: ConnectionMode::Gadget,
            remote_host: String::new(),
            token: " gadget-secret ".to_owned(),
        };

        let resolved = gadget.resolve(None, None);
        assert_eq!(resolved.remote_host.as_deref(), Some(DEFAULT_GADGET_HOST));
        assert_eq!(resolved.token.as_deref(), Some("gadget-secret"));
        assert!(resolved.is_gadget());
        assert!(resolved.is_remote(), "a gadget is reached over TCP");

        // A saved endpoint wins over the loopback default.
        let saved = ConnectionSettings {
            remote_host: "10.0.0.9:27042".to_owned(),
            ..gadget.clone()
        };
        assert_eq!(
            saved.resolve(None, None).remote_host.as_deref(),
            Some("10.0.0.9:27042")
        );

        // An explicit token wins over the stored one.
        assert_eq!(
            gadget.resolve(None, Some(" pasted ")).token.as_deref(),
            Some("pasted")
        );
    }

    #[test]
    fn an_explicit_endpoint_is_a_gadget_only_when_it_is_the_saved_one() {
        let gadget = ConnectionSettings {
            mode: ConnectionMode::Gadget,
            remote_host: String::new(),
            token: String::new(),
        };

        // No saved endpoint: the loopback default is still the gadget.
        let resolved = gadget.resolve(Some(DEFAULT_GADGET_HOST), None);
        assert!(resolved.is_gadget());
        assert_eq!(resolved.remote_host.as_deref(), Some(DEFAULT_GADGET_HOST));

        // Anywhere else may just as well be a real frida-server.
        assert!(!gadget.resolve(Some("10.0.0.5:27042"), None).is_gadget());

        // A saved endpoint makes exactly that host the gadget.
        let saved = ConnectionSettings {
            remote_host: "192.168.1.9:27042".to_owned(),
            ..gadget
        };
        assert!(saved.resolve(Some("192.168.1.9:27042"), None).is_gadget());
        assert!(!saved.resolve(Some("192.168.1.10:27042"), None).is_gadget());
    }

    #[test]
    fn usb_and_remote_resolutions_are_never_gadgets() {
        assert!(!ResolvedConnection::usb().is_gadget());

        let remote = ConnectionSettings {
            mode: ConnectionMode::Remote,
            remote_host: "127.0.0.1:7891".to_owned(),
            token: String::new(),
        };
        assert!(!remote.resolve(None, None).is_gadget());
        assert!(!remote.resolve(Some(DEFAULT_GADGET_HOST), None).is_gadget());
    }

    #[test]
    fn mcp_preferences_round_trip_and_an_impossible_port_falls_back() {
        let (platform, _) = storage_root();
        let platform_for_reopen = Arc::clone(&platform);
        let store = SettingsStore::open(platform).expect("opens");
        let settings = Settings {
            mcp: McpSettings {
                enabled: false,
                port: 80,
                require_auth: false,
                auth_token: "  0123456789abcdef0123456789abcdef  ".to_owned(),
            },
            ..Settings::default()
        };

        let stored = store.save(&settings).expect("saves");

        assert_eq!(stored.mcp.port, DEFAULT_MCP_PORT, "port 80 is a typo");
        assert_eq!(stored.mcp.auth_token.len(), 32);
        assert!(!stored.mcp.enabled);
        assert!(!stored.mcp.require_auth);
        assert_eq!(
            SettingsStore::open(platform_for_reopen)
                .expect("reopens")
                .get(),
            stored
        );

        let bound = store
            .save(&Settings {
                mcp: McpSettings {
                    port: 65535,
                    ..McpSettings::default()
                },
                ..Settings::default()
            })
            .expect("saves");
        assert_eq!(bound.mcp.port, 65535, "an unprivileged high port is kept");
    }

    #[test]
    fn settings_round_trip_and_clamp_the_terminal_height() {
        let (platform, _) = storage_root();
        let platform_for_reopen = Arc::clone(&platform);
        let store = SettingsStore::open(platform).expect("opens");
        let settings = Settings {
            managed_dir: " D:/frida ".to_owned(),
            proxy_url: " http://127.0.0.1:7890 ".to_owned(),
            terminal_height: 5000,
            theme: Theme::System,
            toolchain: ToolchainSettings {
                frida_override: Some("   ".to_owned()),
                ..ToolchainSettings::default()
            },
            ..Settings::default()
        };

        let stored = store.save(&settings).expect("saves");

        assert_eq!(stored.terminal_height, MAX_TERMINAL_HEIGHT);
        assert_eq!(stored.managed_dir, "D:/frida");
        assert_eq!(stored.proxy_url, "http://127.0.0.1:7890");
        assert_eq!(
            stored.toolchain.frida_override, None,
            "a blank override is no override"
        );
        assert_eq!(
            SettingsStore::open(platform_for_reopen)
                .expect("reopens")
                .get(),
            stored
        );

        let low = store
            .save(&Settings {
                terminal_height: 0,
                ..Settings::default()
            })
            .expect("saves");
        assert_eq!(low.terminal_height, MIN_TERMINAL_HEIGHT);
    }

    #[test]
    fn an_unknown_theme_falls_back_to_dark_instead_of_failing() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SETTINGS_FILE),
            json!({"theme": "sepia"}).to_string(),
        )
        .expect("the file is written");

        let store = SettingsStore::open(platform).expect("opens");

        assert_eq!(store.get().theme, Theme::Dark);
    }

    #[test]
    fn logging_is_off_by_default_and_wire_camel_case() {
        let logging = LoggingSettings::default();

        assert_eq!(logging.mode, LogSaveMode::Off);
        assert!(logging.custom_dir.is_empty());
        assert_eq!(logging.max_file_mb, DEFAULT_MAX_LOG_FILE_MB);
        assert_eq!(logging.max_file_bytes(), 50 * 1024 * 1024);

        let encoded = serde_json::to_value(&logging).expect("the block serialises");
        assert_eq!(
            encoded,
            json!({"mode": "off", "customDir": "", "maxFileMb": 50})
        );
    }

    #[test]
    fn a_logging_block_round_trips_and_is_normalized() {
        let (platform, _) = storage_root();
        let platform_for_reopen = Arc::clone(&platform);
        let store = SettingsStore::open(platform).expect("opens");
        let settings = Settings {
            logging: LoggingSettings {
                mode: LogSaveMode::CustomDir,
                custom_dir: "  D:/frida/logs\u{0}\n  ".to_owned(),
                max_file_mb: 9_000,
            },
            ..Settings::default()
        };

        let stored = store.save(&settings).expect("saves");

        assert_eq!(stored.logging.mode, LogSaveMode::CustomDir);
        assert_eq!(stored.logging.custom_dir, "D:/frida/logs");
        assert_eq!(
            stored.logging.max_file_mb, MAX_MAX_LOG_FILE_MB,
            "an impossible cap is clamped, never stored"
        );
        assert_eq!(stored.logging.max_file_bytes(), 500 * 1024 * 1024);
        assert_eq!(
            SettingsStore::open(platform_for_reopen)
                .expect("reopens")
                .get(),
            stored
        );

        let low = store
            .save(&Settings {
                logging: LoggingSettings {
                    max_file_mb: 0,
                    ..LoggingSettings::default()
                },
                ..Settings::default()
            })
            .expect("saves");
        assert_eq!(low.logging.max_file_mb, MIN_MAX_LOG_FILE_MB);
    }

    #[test]
    fn a_settings_file_written_before_logging_existed_still_loads() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SETTINGS_FILE),
            json!({
                "theme": "light",
                "mcp": {"enabled": false, "port": 27045, "requireAuth": true, "authToken": ""},
                "connection": {"mode": "remote", "remoteHost": "127.0.0.1:7891"},
            })
            .to_string(),
        )
        .expect("the file is written");

        let store = SettingsStore::open(platform).expect("an older file is not corrupt");

        assert_eq!(store.get().theme, Theme::Light);
        assert_eq!(
            store.get().logging,
            LoggingSettings::default(),
            "an absent block keeps the defaults rather than failing the read"
        );
    }

    #[test]
    fn an_unknown_log_mode_falls_back_to_off_instead_of_failing() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SETTINGS_FILE),
            json!({"logging": {"mode": "to-the-cloud"}}).to_string(),
        )
        .expect("the file is written");

        let store = SettingsStore::open(platform).expect("opens");

        assert_eq!(store.get().logging.mode, LogSaveMode::Off);
        assert_eq!(
            store.get().logging.max_file_mb,
            DEFAULT_MAX_LOG_FILE_MB,
            "a partial block keeps the defaults it omits"
        );
    }

    #[test]
    fn every_log_save_mode_uses_its_documented_string() {
        for (mode, raw) in [
            (LogSaveMode::Off, "off"),
            (LogSaveMode::AppDir, "app_dir"),
            (LogSaveMode::CustomDir, "custom_dir"),
        ] {
            assert_eq!(mode.as_str(), raw);
            assert_eq!(serde_json::to_value(mode).expect("encodes"), json!(raw));
            assert_eq!(
                serde_json::from_value::<LogSaveMode>(json!(raw)).expect("decodes"),
                mode
            );
        }
    }

    // ---- local script store ----------------------------------------------

    fn script(name: &str) -> ScriptSaveRequest {
        ScriptSaveRequest {
            name: name.to_owned(),
            source: "console.log('hi');".to_owned(),
            ..ScriptSaveRequest::default()
        }
    }

    #[test]
    fn scripts_round_trip_and_sort_favourites_first() {
        let (platform, _) = storage_root();
        let store = LocalScriptStore::open(Arc::clone(&platform))
            .expect("opens")
            .with_clock(stepping_clock(&[
                "2024-01-01T00:00:00Z",
                "2024-01-01T01:00:00Z",
                "2024-01-01T02:00:00Z",
                "2024-01-01T03:00:00Z",
            ]));

        let plain = store.save(script("Plain")).expect("saves");
        let pinned = store
            .save(ScriptSaveRequest {
                favorite: true,
                ..script("Pinned")
            })
            .expect("saves");
        let used = store.save(script("Used")).expect("saves");
        store.record_run(&used.id).expect("records a run");

        assert_eq!(plain.origin, "local");
        assert_eq!(
            store
                .list()
                .iter()
                .map(|item| item.name.as_str())
                .collect::<Vec<_>>(),
            ["Pinned", "Used", "Plain"]
        );

        let reopened = LocalScriptStore::open(platform).expect("reopens");
        assert_eq!(reopened.list().len(), 3);
        assert_eq!(reopened.list()[0].id, pinned.id);
    }

    #[test]
    fn script_tags_are_trimmed_deduplicated_and_capped() {
        let (platform, _) = storage_root();
        let store = LocalScriptStore::open(platform).expect("opens");
        let mut tags: Vec<String> = (0..20).map(|index| format!("tag{index}")).collect();
        tags.insert(0, " #hooks ".to_owned());
        tags.insert(1, "Hooks".to_owned());
        tags.insert(2, "   ".to_owned());

        let saved = store
            .save(ScriptSaveRequest {
                tags,
                ..script("Tagged")
            })
            .expect("saves");

        assert_eq!(saved.tags.len(), MAX_TAGS);
        assert_eq!(saved.tags[0], "hooks");
        assert_eq!(
            saved.tags.iter().filter(|tag| *tag == "hooks").count(),
            1,
            "tags are de-duplicated case-insensitively"
        );
    }

    #[test]
    fn scripts_require_a_name_and_source_within_the_limit() {
        let (platform, _) = storage_root();
        let store = LocalScriptStore::open(platform).expect("opens");

        assert_eq!(
            store.save(script("   ")).expect_err("blank name").code,
            ErrorCode::ParamsInvalid
        );
        assert_eq!(
            store
                .save(ScriptSaveRequest {
                    source: "   ".to_owned(),
                    ..script("Blank source")
                })
                .expect_err("blank source")
                .code,
            ErrorCode::ParamsInvalid
        );

        let at_limit = store
            .save(ScriptSaveRequest {
                source: "a".repeat(MAX_SCRIPT_BYTES),
                ..script("At the limit")
            })
            .expect("2 MiB is allowed");
        assert_eq!(at_limit.source.len(), MAX_SCRIPT_BYTES);

        let error = store
            .save(ScriptSaveRequest {
                source: "a".repeat(MAX_SCRIPT_BYTES + 1),
                ..script("Over the limit")
            })
            .expect_err("oversized source");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
        assert!(error.message.contains("2 MiB"), "{}", error.message);
    }

    #[test]
    fn saving_a_script_with_an_unknown_id_is_reported() {
        let (platform, _) = storage_root();
        let store = LocalScriptStore::open(platform).expect("opens");

        // `Internal`, matching `script_not_found`: the id was supplied by the
        // caller, so this is not a validation failure of a field.
        let error = store
            .save(ScriptSaveRequest {
                id: "ghost".to_owned(),
                ..script("Ghost")
            })
            .expect_err("an unknown id cannot be replaced");

        assert_eq!(error.code, ErrorCode::Internal);
        assert!(error.message.contains("ghost"), "{}", error.message);
        assert!(
            store.list().is_empty(),
            "nothing may be created under a borrowed id"
        );
    }

    #[test]
    fn script_delete_and_record_run_are_idempotent() {
        let (platform, _) = storage_root();
        let store = LocalScriptStore::open(platform).expect("opens");
        let saved = store.save(script("Hook")).expect("saves");

        store.record_run("").expect("a blank id is a no-op");
        store.record_run("ghost").expect("an unknown id is a no-op");
        store.record_run(&saved.id).expect("records a run");
        assert!(!store.list()[0].last_used_at.is_empty());

        store.delete(&saved.id).expect("deletes");
        assert!(store.list().is_empty());
        assert_eq!(
            store.delete(&saved.id).expect_err("already deleted").code,
            ErrorCode::Internal
        );
    }

    #[test]
    fn the_bare_array_v1_0_9_library_still_loads() {
        let (platform, config) = storage_root();
        fs::write(
            config.join(SCRIPTS_FILE),
            json!([{
                "id": "legacy",
                "name": "Legacy",
                "tags": ["#hooks", "Hooks", " ssl "],
                "favorite": true,
                "source": "console.log(1);",
                "origin": "local",
                "createdAt": "2023-12-01T00:00:00Z",
                "updatedAt": "2023-12-01T00:00:00Z",
                "lastUsedAt": "",
            }])
            .to_string(),
        )
        .expect("the v1.0.9 library is written");

        let store = LocalScriptStore::open(platform).expect("a legacy library is not corruption");
        let listed = store.list();

        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "legacy");
        assert_eq!(listed[0].tags, ["hooks", "ssl"]);
        assert!(listed[0].favorite);
    }

    #[test]
    fn importing_a_file_enforces_the_regular_file_utf8_and_size_rules() {
        let (platform, config) = storage_root();
        let store = LocalScriptStore::open(platform).expect("opens");
        let script_path = config.join("hook.js");
        fs::write(&script_path, "console.log('imported');").expect("the script is written");

        let imported = store.import_file(&script_path).expect("imports");
        assert_eq!(imported.name, "hook.js");
        assert_eq!(imported.origin, "imported");
        assert_eq!(imported.source, "console.log('imported');");
        assert_eq!(imported.size_bytes, imported.source.len());

        let directory = store
            .import_file(&config)
            .expect_err("a directory is not a script");
        assert_eq!(directory.code, ErrorCode::ParamsInvalid);

        let binary = config.join("hook.bin");
        fs::write(&binary, [0xff_u8, 0xfe, 0x00]).expect("binary file");
        let invalid_utf8 = store.import_file(&binary).expect_err("not UTF-8");
        assert_eq!(invalid_utf8.code, ErrorCode::ParamsInvalid);

        let oversized = config.join("huge.js");
        fs::write(&oversized, "a".repeat(MAX_SCRIPT_BYTES + 1)).expect("oversized script");
        let too_large = store.import_file(&oversized).expect_err("oversized");
        assert_eq!(too_large.code, ErrorCode::ParamsInvalid);
        assert!(too_large.message.contains("2 MiB"), "{}", too_large.message);

        let missing = store
            .import_file(&config.join("absent.js"))
            .expect_err("a missing file");
        assert_eq!(missing.code, ErrorCode::StorageIo);
    }

    // ---- trust store -----------------------------------------------------

    const FINGERPRINT_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const FINGERPRINT_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    #[test]
    fn trust_tracks_new_trusted_and_changed_sources() {
        let (platform, _) = storage_root();
        let platform_for_reopen = Arc::clone(&platform);
        let store = TrustStore::open(platform).expect("opens");

        assert_eq!(store.get("@owner/project"), None);
        assert_eq!(
            store
                .verify("owner/project", FINGERPRINT_A)
                .expect("verifies"),
            TrustState::New
        );

        store
            .set("@owner/project/", FINGERPRINT_A)
            .expect("trusts the reviewed source");
        assert_eq!(store.get("owner/project"), Some(FINGERPRINT_A.to_owned()));
        assert_eq!(
            store
                .verify("owner/project", FINGERPRINT_A)
                .expect("verifies"),
            TrustState::Trusted
        );
        assert_eq!(
            store
                .verify("owner/project", FINGERPRINT_B)
                .expect("verifies"),
            TrustState::Changed
        );

        let reopened = TrustStore::open(platform_for_reopen).expect("reopens");
        assert_eq!(
            reopened
                .verify("owner/project", FINGERPRINT_A)
                .expect("verifies"),
            TrustState::Trusted,
            "trust survives a restart"
        );
        assert_eq!(
            reopened
                .verify("owner/other", FINGERPRINT_A)
                .expect("verifies"),
            TrustState::New
        );
    }

    #[test]
    fn trust_rejects_malformed_references_and_fingerprints() {
        let (platform, _) = storage_root();
        let store = TrustStore::open(platform).expect("opens");

        for reference in ["", "owner", "owner/project/extra", "own er/project"] {
            let error = store
                .set(reference, FINGERPRINT_A)
                .expect_err("bad reference");
            assert_eq!(error.code, ErrorCode::ParamsInvalid);
        }

        for fingerprint in ["", "abc123", &"z".repeat(64)] {
            let error = store
                .set("owner/project", fingerprint)
                .expect_err("bad fingerprint");
            assert_eq!(error.code, ErrorCode::ParamsInvalid);
        }

        assert_eq!(store.get("owner/project"), None);
    }

    #[test]
    fn the_storage_facade_opens_every_store_under_the_config_directory() {
        let (platform, config) = storage_root();
        let storage = Storage::open(platform).expect("opens");

        assert_eq!(storage.profiles().path(), config.join(PROFILES_FILE));
        assert_eq!(storage.settings().path(), config.join(SETTINGS_FILE));
        assert_eq!(storage.scripts().path(), config.join(SCRIPTS_FILE));
        assert_eq!(storage.trust().path(), config.join(TRUST_FILE));
        assert!(
            config.ends_with(APP_DIR_NAME) || config.exists(),
            "the stores live under the platform's configuration directory"
        );

        storage
            .profiles()
            .save(request("Facade"))
            .expect("a facade store is usable");
        assert_eq!(storage.profiles().list().len(), 1);
    }
}
