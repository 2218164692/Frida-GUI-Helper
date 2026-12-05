//! Behavioural tests for the toolchain module, at its public interface.

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::test_support::{Harness, ADB_OUTPUT, FRIDA_OUTPUT};
use super::{
    PrepareRequest, ProbeFailure, Tool, ToolBinding, ToolSource, ToolState, Toolchain,
    ToolchainConfig, Version,
};
use crate::error::{ErrorCode, RecoveryKind};
use crate::events::{EventName, RecordingEventSink};
use crate::platform::fake::{FakePlatform, ProbeResponse};
use crate::platform::Platform;

const MIRROR: &str = "https://mirror.example/frida";

fn serve(harness: &Harness, url: &str, archive: &Path) {
    harness.http().serve(
        url,
        fs::read(archive).expect("the fixture archive is readable"),
    );
}

fn managed_versions(resolver: &Toolchain, tool: Tool) -> Vec<String> {
    let directory = resolver
        .managed_root()
        .expect("a managed root")
        .join(tool.name());

    match fs::read_dir(directory) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.starts_with('.'))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn leftovers(resolver: &Toolchain) -> Vec<String> {
    let root = resolver.managed_root().expect("a managed root");

    match fs::read_dir(root) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[test]
fn the_ladder_resolves_custom_then_path_then_venv_then_conda_then_pipx_then_managed_then_missing() {
    let harness = Harness::new();
    let platform = harness.platform();

    // Step 2: the process PATH.
    let path_adb = harness.fixture("path-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([path_adb.parent().expect("the path-bin directory")]);

    // Step 3: an active virtual environment, which a GUI launch inherits through
    // the environment rather than through an activated shell.
    let bin_dir = platform.environment_bin_dirs()[0];
    let venv_adb = harness.fixture(&format!("venv/{bin_dir}"), Tool::Adb, ADB_OUTPUT);
    platform.set_env(
        "VIRTUAL_ENV",
        platform.root().join("venv").to_string_lossy().to_string(),
    );

    // Step 4: an active conda prefix.
    let conda_adb = harness.fixture(&format!("conda/{bin_dir}"), Tool::Adb, ADB_OUTPUT);
    platform.set_env(
        "CONDA_PREFIX",
        platform.root().join("conda").to_string_lossy().to_string(),
    );

    // Step 5: pipx.
    let pipx_adb = harness.fixture("pipx", Tool::Adb, ADB_OUTPUT);
    platform.set_env(
        "PIPX_BIN_DIR",
        platform.root().join("pipx").to_string_lossy().to_string(),
    );

    // Step 6: the opt-in managed directory, filled by an explicit prepare.
    let resolver = harness.toolchain_with(ToolchainConfig::default().with_managed_enabled(true));
    let (archive, digest) = harness.tool_archive(Tool::Adb);
    serve(&harness, "https://mirror/adb.zip", &archive);
    let prepared = resolver
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-ladder")
                .with_digest(digest),
        )
        .expect("the managed install succeeds");

    // Step 1: a custom override outranks everything below it.
    let custom_adb = harness.fixture("custom-bin", Tool::Adb, ADB_OUTPUT);
    resolver.set_override(Tool::Adb, Some(custom_adb.clone()));
    assert_binding(&resolver, ToolSource::Custom, &custom_adb);

    // Peel one source at a time; the ladder must hand over in order.
    resolver.set_override(Tool::Adb, None);
    assert_binding(&resolver, ToolSource::Path, &path_adb);

    let empty = platform.root().join("empty-bin");
    fs::create_dir_all(&empty).expect("an empty PATH directory");
    platform.set_path([empty.as_path()]);
    resolver.invalidate();
    assert_binding(&resolver, ToolSource::Venv, &venv_adb);

    platform.set_env("VIRTUAL_ENV", "");
    resolver.invalidate();
    assert_binding(&resolver, ToolSource::Conda, &conda_adb);

    platform.set_env("CONDA_PREFIX", "");
    resolver.invalidate();
    assert_binding(&resolver, ToolSource::Pipx, &pipx_adb);

    platform.set_env("PIPX_BIN_DIR", "");
    resolver.invalidate();
    assert_binding(&resolver, ToolSource::Managed, &prepared.binding.path);

    // Step 7: nothing is left, so the failure names the tool and every probe.
    fs::remove_dir_all(resolver.managed_root().expect("a managed root"))
        .expect("the managed install is removable");
    resolver.invalidate();

    let state = resolver.state(Tool::Adb);
    let error = state.error().expect("the tool is missing");
    assert_eq!(error.code, ErrorCode::ToolchainMissing);
    assert_eq!(
        error.recovery.as_ref().map(|action| action.kind),
        Some(RecoveryKind::OpenSettings)
    );
    assert_eq!(
        error
            .recovery
            .as_ref()
            .and_then(|action| action.target.as_deref()),
        Some("adb")
    );
    let detail = error.detail.as_deref().expect("the probes are listed");
    assert!(detail.contains("path"), "{detail}");
    assert!(detail.contains("managed"), "{detail}");
}

fn assert_binding(resolver: &Toolchain, source: ToolSource, path: &Path) {
    let binding = resolver
        .resolve(Tool::Adb)
        .unwrap_or_else(|error| panic!("{source:?} should resolve: {error}"));
    assert_eq!(binding.source, source, "path {}", binding.path.display());
    assert_eq!(binding.path, path);
}

#[test]
fn one_snapshot_mixes_a_system_adb_with_a_managed_frida() {
    let harness = Harness::new();
    let platform = harness.platform();
    let system_adb = harness.fixture("system-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([system_adb.parent().expect("the system-bin directory")]);

    let resolver = harness.toolchain_with(ToolchainConfig::default().with_managed_enabled(true));
    let (archive, digest) = harness.tool_archive(Tool::Frida);
    serve(&harness, "https://mirror/frida.zip", &archive);
    let prepared = resolver
        .prepare(
            &PrepareRequest::new(Tool::Frida, "https://mirror/frida.zip", "job-mixed")
                .with_digest(digest),
        )
        .expect("the managed frida install succeeds");

    let snapshot = resolver.snapshot();

    let adb = snapshot.binding(Tool::Adb).expect("adb resolves");
    assert_eq!(adb.source, ToolSource::Path);
    assert_eq!(adb.path, system_adb);

    let frida = snapshot.binding(Tool::Frida).expect("frida resolves");
    assert_eq!(frida.source, ToolSource::Managed);
    assert_eq!(frida.path, prepared.binding.path);
    assert_eq!(frida.version.raw(), FRIDA_OUTPUT);

    assert!(snapshot.binding(Tool::FridaPs).is_none());
    assert!(snapshot.is_ready());
    assert!(!snapshot
        .state(Tool::FridaPs)
        .expect("frida-ps is always reported")
        .attempts
        .is_empty());
}

#[test]
fn an_invalid_override_is_a_hard_error_that_never_falls_through_to_path() {
    let harness = Harness::new();
    let platform = harness.platform();
    let on_path = harness.fixture("system-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([on_path.parent().expect("the system-bin directory")]);
    let resolver = harness.toolchain();

    let broken = harness.fixture("broken-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_probe(
        "adb",
        ProbeResponse::Fail {
            text: "adb server version mismatch".to_owned(),
            code: 3,
        },
    );
    resolver.set_override(Tool::Adb, Some(broken.clone()));

    let error = resolver
        .resolve(Tool::Adb)
        .expect_err("an unusable override is authoritative");
    assert_eq!(error.code, ErrorCode::ToolchainProbeFailed);
    let recovery = error.recovery.expect("a recovery action");
    assert_eq!(recovery.kind, RecoveryKind::ResetOverride);
    assert_eq!(recovery.target.as_deref(), Some("adb"));
    assert_eq!(
        platform.command_calls(),
        std::slice::from_ref(&broken),
        "the working PATH install must never be probed"
    );

    // A path that no longer exists is the same hard error, not a fall-through.
    let missing = platform
        .root()
        .join("uninstalled")
        .join(platform.candidate_names("adb")[0].clone());
    resolver.set_override(Tool::Adb, Some(missing));

    let error = resolver
        .resolve(Tool::Adb)
        .expect_err("a stale override is still authoritative");
    assert_eq!(error.code, ErrorCode::ToolchainProbeFailed);
    assert_eq!(
        error.recovery.map(|action| action.kind),
        Some(RecoveryKind::ResetOverride)
    );
    assert_eq!(
        platform.command_calls(),
        [broken],
        "a missing path is not probed and PATH is not tried"
    );
}

#[test]
fn frida_ps_follows_a_custom_frida_override_directory_ahead_of_path() {
    let harness = Harness::new();
    let platform = harness.platform();

    // Global PATH holds an older Frida 16 pair.
    let path_frida = harness.fixture("system-bin", Tool::Frida, "16.5.5");
    let _path_frida_ps = harness.fixture("system-bin", Tool::FridaPs, "16.5.5");
    platform.set_path([path_frida.parent().expect("system-bin directory")]);

    // A separate venv holds Frida 17.31.0 beside its matching frida-ps.
    let venv_frida = harness.fixture("venv-bin", Tool::Frida, "17.31.0");
    let venv_frida_ps = harness.fixture("venv-bin", Tool::FridaPs, "17.31.0");

    let resolver = harness.toolchain();
    resolver.set_override(Tool::Frida, Some(venv_frida.clone()));

    let snapshot = resolver.snapshot();
    let frida = snapshot.binding(Tool::Frida).expect("frida resolves");
    let frida_ps = snapshot.binding(Tool::FridaPs).expect("frida-ps resolves");

    assert_eq!(frida.source, ToolSource::Custom);
    assert_eq!(frida.path, venv_frida);
    assert_eq!(frida_ps.source, ToolSource::Custom);
    assert_eq!(
        frida_ps.path, venv_frida_ps,
        "frida-ps must follow the pinned frida directory instead of falling back to PATH"
    );
}

#[test]
fn a_directory_override_is_not_executable_on_every_host() {
    let harness = Harness::new();
    let platform = harness.platform();
    // A working PATH install exists, so a fall-through would be visible.
    let on_path = harness.fixture("system-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([on_path.parent().expect("the system-bin directory")]);
    let directory = platform.root().join("tools-bin");
    fs::create_dir_all(&directory).expect("a directory named like a tool");

    let resolver = harness.toolchain();
    resolver.set_override(Tool::Adb, Some(directory.clone()));
    let state = resolver.state(Tool::Adb);

    let attempt = state.attempts.first().expect("one recorded attempt");
    assert_eq!(attempt.source, ToolSource::Custom);
    assert_eq!(attempt.failure, ProbeFailure::NotExecutable);
    assert_eq!(attempt.path.as_deref(), Some(directory.as_path()));
    assert_eq!(
        state.error().map(|error| error.code),
        Some(ErrorCode::ToolchainProbeFailed)
    );
    assert!(
        platform.command_calls().is_empty(),
        "a directory is never executed"
    );
}

#[cfg(unix)]
#[test]
fn a_non_executable_override_is_rejected_and_recorded() {
    let harness = Harness::new();
    let platform = harness.platform();
    let plain = platform.write_file("plain-bin/adb", "#!/bin/sh\nexit 0\n");
    let resolver = harness.toolchain();
    resolver.set_override(Tool::Adb, Some(plain.clone()));

    let state = resolver.state(Tool::Adb);

    assert!(!state.is_ready());
    let attempt = state.attempts.first().expect("one recorded attempt");
    assert_eq!(attempt.source, ToolSource::Custom);
    assert_eq!(attempt.path.as_deref(), Some(plain.as_path()));
    assert_eq!(attempt.failure, ProbeFailure::NotExecutable);
    assert_eq!(
        state.error().map(|error| error.code),
        Some(ErrorCode::ToolchainProbeFailed)
    );
}

#[test]
fn a_failing_version_probe_is_recorded_and_never_becomes_a_binding() {
    let harness = Harness::new();
    let platform = harness.platform();
    let adb = harness.fixture("path-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([adb.parent().expect("the path-bin directory")]);
    platform.set_probe(
        "adb",
        ProbeResponse::Fail {
            text: "cannot find the daemon socket".to_owned(),
            code: 4,
        },
    );

    let state = harness.toolchain().state(Tool::Adb);

    assert!(!state.is_ready());
    let attempt = state.attempts.first().expect("one recorded attempt");
    assert!(
        matches!(attempt.failure, ProbeFailure::ProbeFailed(_)),
        "{:?}",
        attempt.failure
    );
    assert!(
        attempt.failure.describe().contains("exited with code 4"),
        "{}",
        attempt.failure.describe()
    );
    assert!(state
        .error()
        .and_then(|error| error.detail.as_deref())
        .is_some_and(|detail| detail.contains("exited with code 4")));
}

#[test]
fn a_probe_without_a_parsable_version_is_reported_as_such() {
    let harness = Harness::new();
    let platform = harness.platform();
    let adb = harness.fixture("path-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([adb.parent().expect("the path-bin directory")]);
    platform.set_probe("adb", ProbeResponse::Ok(String::new()));

    let state = harness.toolchain().state(Tool::Adb);

    assert_eq!(
        state.attempts.first().map(|attempt| &attempt.failure),
        Some(&ProbeFailure::NoVersion(String::new()))
    );
}

#[test]
fn a_probe_that_overruns_its_deadline_is_stopped() {
    let harness = Harness::new();
    let platform = harness.platform();
    let adb = harness.fixture("path-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([adb.parent().expect("the path-bin directory")]);
    platform.set_probe("adb", ProbeResponse::Hang);

    let resolver = harness
        .toolchain_with(ToolchainConfig::default().with_probe_deadline(Duration::from_millis(400)));
    let started = Instant::now();
    let state = resolver.state(Tool::Adb);
    let elapsed = started.elapsed();

    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
    let attempt = state.attempts.first().expect("one recorded attempt");
    assert!(
        attempt.failure.describe().contains("did not answer"),
        "{}",
        attempt.failure.describe()
    );
    assert_eq!(
        platform.terminated_pids().len(),
        1,
        "the overrunning probe tree must be terminated"
    );
}

#[test]
fn resolution_is_cached_until_an_override_changes() {
    let harness = Harness::new();
    let platform = harness.platform();
    let adb = harness.fixture("path-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([adb.parent().expect("the path-bin directory")]);
    let resolver = harness.toolchain();

    let first = resolver.resolve(Tool::Adb).expect("adb resolves");
    assert_eq!(first.source, ToolSource::Path);
    assert_eq!(platform.command_calls().len(), 1);

    let second = resolver
        .resolve(Tool::Adb)
        .expect("the cached binding is reused");
    assert_eq!(second, first);
    assert_eq!(
        platform.command_calls().len(),
        1,
        "a cached resolution must not probe again"
    );

    let other = harness.fixture("other-bin", Tool::Adb, ADB_OUTPUT);
    resolver.set_override(Tool::Adb, Some(other.clone()));
    let third = resolver.resolve(Tool::Adb).expect("the override resolves");
    assert_eq!(third.path, other);
    assert_eq!(third.source, ToolSource::Custom);
    assert_eq!(
        platform.command_calls().len(),
        2,
        "set_override must invalidate the snapshot cache"
    );
}

#[test]
fn a_managed_install_invalidates_a_cached_miss() {
    let harness = Harness::new();
    let resolver = harness.toolchain_with(ToolchainConfig::default().with_managed_enabled(true));

    let cached_miss = resolver
        .resolve(Tool::Adb)
        .expect_err("nothing is installed yet");
    assert_eq!(cached_miss.code, ErrorCode::ToolchainMissing);

    let (archive, digest) = harness.tool_archive(Tool::Adb);
    serve(&harness, "https://mirror/adb.zip", &archive);
    let prepared = resolver
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-invalidate")
                .with_digest(digest),
        )
        .expect("the install succeeds");

    let binding = resolver.resolve(Tool::Adb).expect("the install is active");
    assert_eq!(binding.source, ToolSource::Managed);
    assert_eq!(binding.path, prepared.binding.path);
}

#[test]
fn an_install_the_ladder_was_not_opted_into_is_never_resolved() {
    let harness = Harness::new();
    let manager = resolver_with_managed(&harness);
    let (archive, digest) = harness.tool_archive(Tool::Adb);
    serve(&harness, "https://mirror/adb.zip", &archive);
    manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-opt-in")
                .with_digest(digest),
        )
        .expect("the archive installs");
    assert_eq!(managed_versions(&manager, Tool::Adb), ["1.0.41"]);

    // Same platform, same install, but the ladder was not opted in.
    let opted_out = harness.toolchain();
    assert!(!opted_out.snapshot().managed_enabled);
    let state = opted_out.state(Tool::Adb);

    assert_eq!(
        state.error().map(|error| error.code),
        Some(ErrorCode::ToolchainMissing)
    );
    assert!(
        state
            .attempts
            .iter()
            .all(|attempt| attempt.source != ToolSource::Managed),
        "the managed directory must not participate: {:?}",
        state.attempts
    );

    // Naming a managed directory is itself an opt-in, even without the flag.
    let configured = harness.toolchain_with(
        ToolchainConfig::default()
            .with_managed_dir(manager.managed_root().expect("a managed root")),
    );
    assert_eq!(
        configured
            .resolve(Tool::Adb)
            .expect("the install is visible")
            .source,
        ToolSource::Managed
    );
}

#[test]
fn prepare_installs_a_verified_archive_and_records_what_it_verified() {
    let harness = Harness::new();
    let manager = resolver_with_managed(&harness);

    let (archive, digest) = harness.tool_archive(Tool::Adb);
    serve(&harness, "https://mirror/adb.zip", &archive);
    let prepared = manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-prepare")
                .with_digest(digest.clone())
                .with_expected_version("1.0.41"),
        )
        .expect("the prepared install succeeds");

    assert_eq!(prepared.binding.source, ToolSource::Managed);
    assert_eq!(prepared.binding.version.raw(), "1.0.41");
    assert_eq!(prepared.archive_sha256, digest);
    assert!(prepared.binding.path.is_file());
    assert!(prepared
        .version_dir
        .ends_with(Path::new("managed").join("adb").join("1.0.41")));

    let meta: serde_json::Value = serde_json::from_slice(
        &fs::read(prepared.version_dir.join("meta.json")).expect("meta.json is written"),
    )
    .expect("meta.json is JSON");
    assert_eq!(meta["tool"], "adb");
    assert_eq!(meta["version"], "1.0.41");
    assert_eq!(meta["sha256"], digest.as_str());
    assert!(meta["executable"]
        .as_str()
        .is_some_and(|path| path.starts_with("platform-tools/")));

    assert!(
        leftovers(&manager).is_empty(),
        "download and staging workspaces must be removed: {:?}",
        leftovers(&manager)
    );
    assert_eq!(managed_versions(&manager, Tool::Adb), ["1.0.41"]);

    let events = harness.sink().events();
    assert!(!events.is_empty(), "a prepare reports progress");
    assert!(events
        .iter()
        .all(|event| event.name() == EventName::RuntimeProgress));
    assert!(events.iter().any(|event| event.body()["phase"] == "done"));
    assert!(events
        .iter()
        .all(|event| event.body()["jobId"] == "job-prepare"));
}

#[test]
fn prepare_installs_nothing_without_a_verified_digest() {
    let harness = Harness::new();
    let manager = resolver_with_managed(&harness);
    let (archive, digest) = harness.tool_archive(Tool::Adb);
    serve(&harness, "https://mirror/adb.zip", &archive);

    let missing = manager
        .prepare(&PrepareRequest::new(
            Tool::Adb,
            "https://mirror/adb.zip",
            "job-no-digest",
        ))
        .expect_err("no digest means no install");
    assert_eq!(missing.code, ErrorCode::ChecksumMismatch);
    assert_eq!(
        harness.http().call_count(),
        0,
        "a missing digest must be refused before any transfer"
    );
    assert!(managed_versions(&manager, Tool::Adb).is_empty());
    assert!(leftovers(&manager).is_empty(), "{:?}", leftovers(&manager));

    // An unusable pin is the same fail-closed shape: no transfer, no disk.
    let unpinned = manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-bad-pin")
                .with_digest(digest.clone())
                .with_expected_version("not a version"),
        )
        .expect_err("an unusable pin means no install");
    assert_eq!(unpinned.code, ErrorCode::ToolchainVersionMismatch);
    assert_eq!(
        harness.http().call_count(),
        0,
        "an unusable pin must be refused before any transfer"
    );
    assert!(leftovers(&manager).is_empty(), "{:?}", leftovers(&manager));

    let mismatched = manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-bad-digest")
                .with_digest("0".repeat(64)),
        )
        .expect_err("a wrong digest means no install");
    assert_eq!(mismatched.code, ErrorCode::ChecksumMismatch);
    assert_ne!(digest, "0".repeat(64));
    assert!(managed_versions(&manager, Tool::Adb).is_empty());
    assert!(leftovers(&manager).is_empty(), "{:?}", leftovers(&manager));
}

#[test]
fn prepare_refuses_an_archive_that_escapes_the_target_directory() {
    let harness = Harness::new();
    let manager = resolver_with_managed(&harness);
    let (archive, digest) = harness.write_archive(&[
        ("../evil.txt", b"pwned"),
        ("platform-tools/../evil.txt", b"pwned"),
    ]);
    serve(&harness, "https://mirror/evil.zip", &archive);

    let error = manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/evil.zip", "job-slip")
                .with_digest(digest),
        )
        .expect_err("a traversal archive is refused");

    assert_eq!(error.code, ErrorCode::DownloadFailed);
    let managed_root = manager.managed_root().expect("a managed root");
    assert!(
        !managed_root.join("evil.txt").exists(),
        "nothing may be written beside the target directory"
    );
    assert!(!harness.platform().root().join("evil.txt").exists());
    assert!(managed_versions(&manager, Tool::Adb).is_empty());
    assert!(leftovers(&manager).is_empty(), "{:?}", leftovers(&manager));
}

#[test]
fn prepare_reports_an_archive_without_the_tool_it_should_ship() {
    let harness = Harness::new();
    let manager = resolver_with_managed(&harness);
    let (archive, digest) = harness.write_archive(&[("platform-tools/README.txt", b"only docs")]);
    serve(&harness, "https://mirror/docs.zip", &archive);

    let error = manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/docs.zip", "job-empty")
                .with_digest(digest),
        )
        .expect_err("the archive does not contain adb");

    assert_eq!(error.code, ErrorCode::ToolchainProbeFailed);
    assert!(error.message.contains("adb"), "{}", error.message);
    assert!(leftovers(&manager).is_empty(), "{:?}", leftovers(&manager));
}

#[test]
fn prepare_refuses_an_archive_whose_version_is_not_the_pinned_one() {
    let harness = Harness::new();
    let manager = resolver_with_managed(&harness);
    let (archive, digest) = harness.tool_archive(Tool::Adb);
    serve(&harness, "https://mirror/adb.zip", &archive);

    let error = manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-pinned")
                .with_digest(digest)
                .with_expected_version("2.0.0"),
        )
        .expect_err("the archive ships a different version");

    assert_eq!(error.code, ErrorCode::ToolchainVersionMismatch);
    assert!(managed_versions(&manager, Tool::Adb).is_empty());
    assert!(leftovers(&manager).is_empty(), "{:?}", leftovers(&manager));
}

#[test]
fn versions_are_read_from_each_tool_output_and_compared_numerically() {
    let adb = Version::parse(ADB_OUTPUT).expect("adb prints a version");
    assert_eq!(adb.raw(), "1.0.41");
    assert_eq!(
        Version::parse(FRIDA_OUTPUT)
            .expect("frida prints a version")
            .raw(),
        "17.16.4"
    );
    assert!(Version::parse("no version here").is_none());
    assert_eq!(
        Version::parse("frida-ps 16"),
        None,
        "a bare build number is not a version"
    );

    assert!(
        Version::parse("17.16.4").expect("version") > Version::parse("17.9.0").expect("version")
    );
    assert!(Version::parse("1.0.41").expect("version") > Version::parse("1.0.9").expect("version"));
    assert_eq!(
        Version::parse("17.16").expect("version"),
        Version::parse("17.16.0").expect("version")
    );
}

#[test]
fn equal_versions_hash_equally_even_with_their_trailing_zeros() {
    use std::collections::hash_map::DefaultHasher;
    use std::collections::HashSet;
    use std::hash::{Hash, Hasher};

    fn hash_of(text: &str) -> u64 {
        let mut hasher = DefaultHasher::new();
        Version::parse(text).expect("a version").hash(&mut hasher);
        hasher.finish()
    }

    assert_eq!(
        Version::parse("17.16"),
        Version::parse("17.16.0"),
        "trailing zeros compare equal"
    );
    assert_eq!(hash_of("17.16"), hash_of("17.16.0"));
    assert_eq!(hash_of("1.0.0"), hash_of("1.0"));
    assert_eq!(hash_of("0.0"), hash_of("0.0.0"));

    // The contract a map key depends on: an equal version is found again.
    let mut seen = HashSet::new();
    seen.insert(Version::parse("17.16").expect("a version"));
    assert!(seen.contains(&Version::parse("17.16.0").expect("a version")));

    // Different versions must still hash apart.
    assert_ne!(hash_of("1.0.41"), hash_of("1.0.9"));
    assert!(!seen.contains(&Version::parse("17.17").expect("a version")));
}

#[test]
fn a_binding_reports_its_probed_version_and_provenance() {
    let harness = Harness::new();
    let platform = harness.platform();
    let adb = harness.fixture("path-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([adb.parent().expect("the path-bin directory")]);

    let binding: ToolBinding = harness
        .toolchain()
        .resolve(Tool::Adb)
        .expect("adb resolves");

    assert_eq!(binding.version.raw(), "1.0.41");
    assert_eq!(binding.source, ToolSource::Path);
    assert_eq!(binding.label(), "1.0.41 (System PATH)");
}

#[test]
fn the_snapshot_serialises_for_the_ipc_boundary() {
    let harness = Harness::new();
    let platform = harness.platform();
    let adb = harness.fixture("path-bin", Tool::Adb, ADB_OUTPUT);
    platform.set_path([adb.parent().expect("the path-bin directory")]);

    let snapshot = harness.toolchain().snapshot();
    let encoded = serde_json::to_value(&snapshot).expect("the snapshot serialises");

    assert_eq!(encoded["tools"][0]["tool"], "adb");
    assert_eq!(encoded["tools"][0]["binding"]["source"], "path");
    assert_eq!(encoded["tools"][0]["binding"]["version"], "1.0.41");
    assert!(encoded["tools"][0]["attempts"].is_array());
    assert_eq!(encoded["managedEnabled"], false);
    assert_eq!(encoded["managedDir"], serde_json::Value::Null);
    assert!(encoded["capturedAt"].is_string());
}

fn resolver_with_managed(harness: &Harness) -> Toolchain {
    harness.toolchain_with(ToolchainConfig::default().with_managed_enabled(true))
}

/// Keeps the mirror constant meaningful: every prepared URL is absolute.
#[test]
fn prepared_archives_are_fetched_from_the_url_the_request_names() {
    let harness = Harness::new();
    let manager = resolver_with_managed(&harness);
    let (archive, digest) = harness.tool_archive(Tool::Adb);
    let url = format!("{MIRROR}/platform-tools-latest.zip");
    harness.http().serve(
        &url,
        fs::read(&archive).expect("the fixture archive is readable"),
    );

    manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, &url, "job-url")
                .with_digest(digest)
                .with_expected_version("1.0.41"),
        )
        .expect("the archive installs");

    assert_eq!(harness.http().calls(), [url]);
}

/// The state type is part of the interface; this keeps it usable in isolation.
#[test]
fn a_tool_state_reports_readiness_without_a_binding() {
    let state = ToolState {
        tool: Tool::Frida,
        binding: None,
        error: None,
        attempts: Vec::new(),
    };

    assert!(!state.is_ready());
    assert!(state.binding().is_none());
}

/// Prepares under a configured managed directory rather than the cache default.
#[test]
fn a_configured_managed_directory_replaces_the_cache_default() {
    let harness = Harness::new();
    let managed = harness.platform().root().join("managed-tools");
    let manager = harness.toolchain_with(
        ToolchainConfig::default()
            .with_managed_enabled(true)
            .with_managed_dir(&managed),
    );
    let (archive, digest) = harness.tool_archive(Tool::Adb);
    serve(&harness, "https://mirror/adb.zip", &archive);

    let prepared = manager
        .prepare(
            &PrepareRequest::new(Tool::Adb, "https://mirror/adb.zip", "job-dir")
                .with_digest(digest),
        )
        .expect("the archive installs into the configured directory");

    assert!(prepared.version_dir.starts_with(&managed));
    assert_eq!(manager.managed_root().expect("a managed root"), managed);
}

#[test]
fn the_server_cache_is_built_from_the_configured_mirror() {
    let harness = Harness::new();
    let manager = harness.toolchain_with(
        ToolchainConfig::default().with_mirror_base_url("https://mirror.example/frida/releases"),
    );
    let cache = manager.server();

    assert_eq!(
        cache.asset_name("17.16.4", super::Abi::Arm64),
        "frida-server-17.16.4-android-arm64.xz"
    );
    assert_eq!(
        cache.asset_url("17.16.4", super::Abi::Arm64),
        "https://mirror.example/frida/releases/download/17.16.4/frida-server-17.16.4-android-arm64.xz"
    );
}

#[test]
fn the_production_resolver_builds_a_rustls_client_and_reports_a_bad_proxy() {
    let platform = Arc::new(FakePlatform::new());
    let sink = Arc::new(RecordingEventSink::new());

    let manager = Toolchain::production(
        Arc::clone(&platform) as Arc<dyn Platform>,
        ToolchainConfig::default(),
        Arc::clone(&sink) as Arc<dyn crate::events::EventSink>,
    )
    .expect("the production client builds without touching the network");
    assert!(!manager.snapshot().managed_enabled);

    let error = Toolchain::production(
        platform,
        ToolchainConfig::default().with_proxy_url("::not-a-proxy::"),
        sink,
    )
    .expect_err("an unusable proxy URL is refused");

    assert_eq!(error.code, ErrorCode::DownloadFailed);
}

#[test]
fn reconfiguring_the_production_resolver_rebuilds_its_transport() {
    let platform = Arc::new(FakePlatform::new());
    let sink = Arc::new(RecordingEventSink::new());
    let manager = Toolchain::production(
        platform as Arc<dyn Platform>,
        ToolchainConfig::default(),
        sink as Arc<dyn crate::events::EventSink>,
    )
    .expect("the production client builds");

    manager
        .configure(
            ToolchainConfig::default()
                .with_proxy_url("http://127.0.0.1:7890")
                .with_mirror_base_url("https://mirror.example/frida"),
        )
        .expect("a valid proxy is accepted");
    assert_eq!(manager.config().proxy_url, "http://127.0.0.1:7890");
    assert_eq!(
        manager.server().asset_url("17.16.4", super::Abi::Arm64),
        "https://mirror.example/frida/17.16.4/frida-server-17.16.4-android-arm64.xz"
    );

    let error = manager
        .configure(ToolchainConfig::default().with_proxy_url("::not-a-proxy::"))
        .expect_err("an unusable proxy is refused");
    assert_eq!(error.code, ErrorCode::DownloadFailed);
    assert_eq!(
        manager.config().proxy_url,
        "http://127.0.0.1:7890",
        "a refused configuration must not be committed"
    );
}

#[test]
fn configure_never_replaces_an_injected_transport() {
    let harness = Harness::new();
    let manager = harness.toolchain();

    manager
        .configure(ToolchainConfig::default().with_proxy_url("::injected-transport-wins::"))
        .expect("an injected transport is authoritative and needs no proxy");

    assert_eq!(manager.config().proxy_url, "::injected-transport-wins::");
}
