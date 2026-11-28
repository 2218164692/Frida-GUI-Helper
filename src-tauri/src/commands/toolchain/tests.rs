//! Contract tests for the toolchain and server commands.
//!
//! Each case goes through the registered command with a managed `AppState`, so it
//! exercises the same state injection, boundary validation, and DTO conversion
//! the webview triggers.

use serde_json::json;

use super::*;
use crate::commands::test_support::{decode, field, run, wire_keys, Harness};
use crate::core::toolchain::test_support::{sha256_of, write_zip};
use crate::core::toolchain::{Abi, Tool, ToolSource};
use crate::error::ErrorCode;
use crate::platform::Platform as _;

/// The version the fakes report, which managed installs are pinned to.
const FRIDA_VERSION: &str = crate::state::test_support::FRIDA_VERSION;

#[test]
fn a_snapshot_reports_every_tool_and_its_provenance_in_camel_case() {
    let harness = Harness::new();

    let snapshot = toolchain_snapshot(harness.state()).expect("the snapshot never fails");
    let encoded = serde_json::to_value(&snapshot).expect("the snapshot serialises");

    assert_eq!(
        wire_keys(&encoded),
        ["capturedAt", "managedDir", "managedEnabled", "tools"]
    );
    let tools = field(&encoded, "tools").as_array().expect("tools array");
    assert_eq!(tools.len(), 3, "adb, frida, and frida-ps are all reported");

    let adb = tools
        .iter()
        .find(|state| field(state, "tool") == &json!("adb"))
        .expect("adb is reported");
    assert_eq!(
        wire_keys(adb),
        ["attempts", "binding", "error", "tool"],
        "a resolved tool reports no error body"
    );
    let binding = field(adb, "binding");
    assert_eq!(
        wire_keys(binding),
        ["path", "source", "tool", "version"],
        "a binding reports where it is, what it reports, and where it came from"
    );
    assert_eq!(field(binding, "source"), &json!("path"));
    assert_eq!(
        field(binding, "version"),
        &json!(crate::state::test_support::ADB_VERSION
            .split_whitespace()
            .last()
            .unwrap_or_default())
    );
}

#[test]
fn an_override_is_applied_persisted_and_cleared_through_the_command() {
    let harness = Harness::new();
    let adb = harness.platform.write_executable("custom", "adb");

    let snapshot = toolchain_set_override(
        harness.state(),
        decode(json!({
            "tool": "adb",
            "path": adb.to_string_lossy(),
        })),
    )
    .expect("the override is applied");

    let binding = snapshot.binding(crate::core::toolchain::Tool::Adb);
    assert_eq!(
        binding.map(|binding| binding.source),
        Some(ToolSource::Custom)
    );
    assert_eq!(
        binding.map(|binding| binding.path.as_path()),
        Some(adb.as_path())
    );
    assert_eq!(
        harness.state().settings().toolchain.adb_override,
        Some(adb.to_string_lossy().into_owned()),
        "the choice survives a restart"
    );

    toolchain_set_override(
        harness.state(),
        decode(json!({"tool": "adb", "path": null})),
    )
    .expect("the override is cleared");

    assert_eq!(harness.state().settings().toolchain.adb_override, None);
}

#[test]
fn an_unknown_tool_is_refused_at_the_boundary() {
    let harness = Harness::new();

    let error = toolchain_set_override(
        harness.state(),
        decode(json!({"tool": "frida-ps", "path": null})),
    )
    .expect_err("frida-ps cannot be overridden");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(error.message.contains("frida-ps"), "{}", error.message);
}

#[test]
fn a_prepare_without_a_url_or_digest_installs_nothing() {
    let harness = Harness::new();

    let error = run(toolchain_prepare(
        harness.state(),
        decode(json!({"tool": "frida"})),
    ))
    .expect_err("a request with no artifact is refused");
    assert_eq!(error.code, ErrorCode::ParamsInvalid);

    let error = run(toolchain_prepare(
        harness.state(),
        decode(json!({"tool": "frida", "url": "https://mirror.test/frida.zip"})),
    ))
    .expect_err("an unverifiable archive fails closed");
    assert_eq!(error.code, ErrorCode::ChecksumMismatch);
    assert!(
        harness.http.calls().is_empty(),
        "nothing is downloaded before the digest is known"
    );
}

#[test]
fn a_prepare_of_an_unknown_tool_never_reaches_the_network() {
    let harness = Harness::new();

    let error = run(toolchain_prepare(
        harness.state(),
        decode(json!({
            "tool": "gdb",
            "url": "https://mirror.test/gdb.zip",
            "digest": "0".repeat(64),
        })),
    ))
    .expect_err("an unknown tool is a boundary failure");

    assert_eq!(error.code, ErrorCode::ParamsInvalid);
    assert!(harness.http.calls().is_empty());
}

#[test]
fn server_ensure_refuses_an_unknown_abi_before_any_download() {
    let harness = Harness::new();

    let error = run(server_ensure(
        harness.state(),
        decode(json!({"abi": "mips", "digest": "0".repeat(64)})),
    ))
    .expect_err("there is no best guess for an ABI");

    assert_eq!(error.code, ErrorCode::AbiUnsupported);
    assert!(harness.http.calls().is_empty());
}

#[test]
fn server_ensure_defaults_the_version_to_the_resolved_cli_and_fails_closed() {
    let harness = Harness::new();

    let error = run(server_ensure(
        harness.state(),
        decode(json!({"abi": "arm64-v8a"})),
    ))
    .expect_err("a missing digest is refused");

    assert_eq!(error.code, ErrorCode::ChecksumMismatch);
    assert!(harness.http.calls().is_empty());
}

#[test]
fn a_verified_archive_is_installed_into_the_managed_directory() {
    let harness = Harness::new();
    let name = harness
        .platform
        .candidate_names("frida")
        .into_iter()
        .next()
        .expect("every tool has a candidate name");
    // A real archive lays the tool out under one of the directories the
    // installer searches, exactly as the upstream bundles do.
    let entry = format!("platform-tools/{name}");
    let archive = harness.platform.root().join("frida.zip");
    write_zip(&archive, &[(entry.as_str(), &b"fixture binary"[..])]);
    let bytes = std::fs::read(&archive).expect("the fixture archive is readable");
    let digest = sha256_of(&bytes);
    let url = "https://mirror.test/frida.zip";
    harness.http.serve(url, bytes);

    let snapshot = run(toolchain_prepare(
        harness.state(),
        decode(json!({
            "tool": "frida",
            "version": FRIDA_VERSION,
            "url": url,
            "digest": digest,
        })),
    ))
    .expect("the verified archive installs");

    assert_eq!(harness.http.calls(), vec![url.to_owned()]);
    let version_dir = harness
        .platform
        .dirs()
        .cache
        .join("toolchain")
        .join("managed")
        .join("frida")
        .join(FRIDA_VERSION);
    assert!(
        version_dir.join("meta.json").is_file(),
        "the install records what it verified: {version_dir:?}"
    );
    assert_eq!(
        snapshot.binding(Tool::Frida).map(|binding| binding.source),
        Some(ToolSource::Path),
        "installing never silently redirects a tool the ladder already found"
    );
}

#[test]
fn a_cached_artifact_is_reused_and_reports_every_wire_field() {
    let harness = Harness::new();
    let seeded = crate::core::adb::test_support::seed_server_artifact(
        &harness.state().toolchain.server(),
        FRIDA_VERSION,
        Abi::Arm64,
    );

    let artifact = run(server_ensure(
        harness.state(),
        decode(json!({"abi": "arm64-v8a"})),
    ))
    .expect("the verified cache entry is reused");
    let encoded = serde_json::to_value(&artifact).expect("the artifact serialises");

    assert_eq!(
        wire_keys(&encoded),
        [
            "abi",
            "fromCache",
            "path",
            "sha256",
            "size",
            "source",
            "version"
        ],
        "the mirror in frontend/src/ipc/types.ts declares exactly these"
    );
    assert_eq!(artifact.path, seeded);
    assert_eq!(field(&encoded, "fromCache"), &json!(true));
    assert_eq!(field(&encoded, "abi"), &json!(Abi::Arm64.as_str()));
    assert_eq!(field(&encoded, "version"), &json!(FRIDA_VERSION));
    assert_eq!(
        artifact.sha256.len(),
        64,
        "the digest is a SHA-256, not a placeholder"
    );
    assert_eq!(
        field(&encoded, "sha256"),
        &json!(artifact.sha256),
        "and it is on the wire"
    );
    assert!(
        harness.http.calls().is_empty(),
        "a cache hit downloads nothing: {:?}",
        harness.http.calls()
    );
}

#[test]
fn server_ensure_of_an_uncached_abi_fails_closed_without_a_digest() {
    let harness = Harness::new();

    let error = run(server_ensure(
        harness.state(),
        decode(json!({"abi": "x86_64", "version": FRIDA_VERSION})),
    ))
    .expect_err("nothing is cached and no digest was published");

    assert_eq!(error.code, ErrorCode::ChecksumMismatch);
    assert!(harness.http.calls().is_empty());
}
