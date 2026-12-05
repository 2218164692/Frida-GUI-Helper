//! Contract tests for the updater commands.
//!
//! The engine is covered by `core/updater.rs`; these cases prove the IPC seam:
//! the registered body reaches the injected transport, the blocking task
//! returns the engine's payload, and a failure crosses as the `AppError`
//! envelope. Nothing here reaches the network.

use std::fs;

use serde_json::json;
use sha2::{Digest, Sha256};

use super::*;
use crate::commands::test_support::{field, run, wire_keys, Harness};
use crate::core::updater::{
    UpdateInstallRequest, MAX_INSTALLER_BYTES, RELEASES_LATEST_URL, UPDATE_JOB_ID,
};
use crate::platform::Platform;

/// A published release, deliberately far ahead of this build so the comparison
/// does not depend on which version the repository is at.
const RELEASE_VERSION: &str = "9.9.9";

const INSTALLER_NAME: &str = "Frida-GUI-Helper_9.9.9_x64-setup.exe";

/// The installer bytes every fixture serves.
const INSTALLER: &[u8] = b"verified installer bytes";

fn installer_url() -> String {
    format!("https://github.com/2218164692/Frida-GUI-Helper/releases/download/v{RELEASE_VERSION}/{INSTALLER_NAME}")
}

fn sums_url() -> String {
    format!("https://github.com/2218164692/Frida-GUI-Helper/releases/download/v{RELEASE_VERSION}/SHA256SUMS")
}

fn release_url() -> String {
    format!("https://github.com/2218164692/Frida-GUI-Helper/releases/tag/v{RELEASE_VERSION}")
}

/// GitHub's release document, trimmed to the fields the updater reads.
fn release_document() -> String {
    json!({
        "tag_name": format!("v{RELEASE_VERSION}"),
        "name": format!("Frida GUI Helper {RELEASE_VERSION}"),
        "html_url": release_url(),
        "published_at": "2025-01-02T03:04:05Z",
        "body": "Fixes the restricted-shell process list.",
        "assets": [
            {
                "name": INSTALLER_NAME,
                "browser_download_url": installer_url(),
                "size": INSTALLER.len(),
            },
            {
                "name": "SHA256SUMS",
                "browser_download_url": sums_url(),
                "size": 128,
            },
        ],
    })
    .to_string()
}

fn digest() -> String {
    Sha256::digest(INSTALLER)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn request() -> UpdateInstallRequest {
    UpdateInstallRequest {
        version: RELEASE_VERSION.to_owned(),
        installer_name: INSTALLER_NAME.to_owned(),
        installer_url: installer_url(),
        sha256_sums_url: sums_url(),
        release_url: release_url(),
    }
}

/// Serves the release feed, the checksum list, and the installer.
fn serve_release(harness: &Harness, sums: &str) {
    harness
        .updater_transport
        .text(RELEASES_LATEST_URL, release_document())
        .text(sums_url(), sums)
        .file(installer_url(), INSTALLER.to_vec());
}

#[test]
fn update_check_reports_a_newer_release_with_its_installer() {
    let harness = Harness::new();
    harness
        .updater_transport
        .text(RELEASES_LATEST_URL, release_document());

    let result = run(update_check(harness.state())).expect("the feed answers");
    let encoded = serde_json::to_value(&result).expect("the result serialises");

    assert!(result.update_available);
    assert_eq!(result.current_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(result.latest_version, RELEASE_VERSION);
    assert_eq!(result.installer_name, INSTALLER_NAME);
    assert_eq!(result.installer_url, installer_url());
    assert_eq!(result.sha256_sums_url, sums_url());
    assert_eq!(
        wire_keys(&encoded),
        [
            "currentVersion",
            "installerName",
            "installerSize",
            "installerUrl",
            "latestVersion",
            "notes",
            "publishedAt",
            "releaseName",
            "releaseUrl",
            "sha256SumsUrl",
            "updateAvailable",
        ],
        "the payload is camelCase on the wire"
    );
    assert_eq!(
        field(&encoded, "installerSize"),
        &json!(INSTALLER.len()),
        "the declared asset size crosses as a number"
    );
}

#[test]
fn a_feed_the_transport_cannot_answer_is_a_classified_failure() {
    let harness = Harness::new();

    let error = run(update_check(harness.state())).expect_err("no answer is served");

    assert_eq!(error.code, crate::error::ErrorCode::DownloadFailed);
}

#[test]
fn update_install_downloads_verifies_and_launches_the_installer() {
    let harness = Harness::new();
    serve_release(&harness, &format!("{}  {INSTALLER_NAME}\n", digest()));

    let outcome = run(update_install(harness.state(), request())).expect("the install succeeds");

    let destination = std::path::PathBuf::from(&outcome.installer_path);
    assert!(destination.is_file());
    assert!(
        destination.starts_with(harness.platform.cache_dir().expect("a cache dir")),
        "the installer is written inside the cache: {}",
        outcome.installer_path
    );

    assert_eq!(outcome.version, RELEASE_VERSION);
    assert_eq!(outcome.sha256, digest());
    assert!(outcome.launched);
    assert_eq!(outcome.release_url, release_url());
    assert_eq!(
        fs::read(&destination).expect("the verified installer is saved"),
        INSTALLER
    );
    assert_eq!(harness.platform.launched_installers(), [destination]);
    assert_eq!(harness.updater_transport.downloads(), [installer_url()]);
    assert!(
        MAX_INSTALLER_BYTES > INSTALLER.len() as u64,
        "the fixture stays inside the size bound"
    );

    let progress: Vec<_> = harness
        .emitted
        .events()
        .into_iter()
        .filter(|event| event.name() == crate::events::EventName::RuntimeProgress)
        .filter_map(|event| {
            event.body()["jobId"]
                .as_str()
                .is_some_and(|id| id.starts_with(&format!("{UPDATE_JOB_ID}-")))
                .then(|| event.body()["phase"].clone())
        })
        .collect();
    assert!(
        progress.contains(&json!("done")),
        "the install finishes with a done event: {progress:?}"
    );
}

#[test]
fn a_tampered_installer_is_refused_and_never_launched() {
    let harness = Harness::new();
    let other = Sha256::digest(b"some other build")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    serve_release(&harness, &format!("{other}  {INSTALLER_NAME}\n"));

    let error = run(update_install(harness.state(), request()))
        .expect_err("the bytes do not match the published digest");

    assert_eq!(error.code, crate::error::ErrorCode::ChecksumMismatch);
    assert!(
        harness.platform.launched_installers().is_empty(),
        "an unverified installer is never started"
    );
    let directory = harness
        .platform
        .cache_dir()
        .expect("the fake platform has a cache")
        .join("updates");
    let leftovers: Vec<_> = fs::read_dir(&directory)
        .expect("the updates directory exists")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        leftovers.is_empty(),
        "the partial file is deleted, found {leftovers:?}"
    );
}
