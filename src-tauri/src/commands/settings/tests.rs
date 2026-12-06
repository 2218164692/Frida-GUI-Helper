//! Contract tests for the settings commands.

use serde_json::json;

use super::*;
use crate::commands::test_support::{field, wire_keys, Harness};

#[test]
fn settings_get_reports_the_documented_defaults() {
    let harness = Harness::new();

    let settings = settings_get(harness.state()).expect("settings always read");
    let encoded = serde_json::to_value(&settings).expect("settings serialise");

    assert_eq!(
        wire_keys(&encoded),
        [
            "autoPreflightBeforeInject",
            "connection",
            "logging",
            "managedDir",
            "mcp",
            "mirrorBaseUrl",
            "proxyUrl",
            "terminalHeight",
            "theme",
            "toolchain"
        ]
    );
    assert_eq!(field(&encoded, "theme"), &json!("dark"));
    assert!(!settings.auto_preflight_before_inject);
    assert!(settings.mirror_base_url.starts_with("https://"));
    // The built-in MCP server is on by default, on its documented loopback port,
    // and demands a token.
    assert_eq!(field(&encoded, "mcp").get("enabled"), Some(&json!(true)));
    assert_eq!(
        field(&encoded, "mcp").get("port"),
        Some(&json!(crate::core::storage::DEFAULT_MCP_PORT))
    );
    assert_eq!(
        field(&encoded, "mcp").get("requireAuth"),
        Some(&json!(true))
    );
    assert_eq!(field(&encoded, "mcp").get("authToken"), Some(&json!("")));
}

#[test]
fn settings_save_persists_and_applies_what_it_reports() {
    let harness = Harness::new();
    let mut settings = settings_get(harness.state()).expect("settings always read");
    settings.theme = crate::core::storage::Theme::Light;
    settings.terminal_height = 420;
    settings.auto_preflight_before_inject = true;
    settings.mirror_base_url = "https://mirror.test/frida".to_owned();
    settings.proxy_url = "http://127.0.0.1:7890".to_owned();

    let saved = settings_save(harness.state(), settings).expect("the settings are saved");
    let encoded = serde_json::to_value(&saved).expect("settings serialise");

    assert_eq!(field(&encoded, "theme"), &json!("light"));
    assert_eq!(field(&encoded, "terminalHeight"), &json!(420));
    assert_eq!(field(&encoded, "autoPreflightBeforeInject"), &json!(true));
    assert_eq!(
        field(&encoded, "mirrorBaseUrl"),
        &json!("https://mirror.test/frida")
    );

    assert_eq!(
        settings_get(harness.state()).expect("settings always read"),
        saved,
        "the file returns what the command reported"
    );
    let config = harness.state().toolchain.config();
    assert_eq!(config.mirror_base_url, "https://mirror.test/frida");
    assert_eq!(config.proxy_url, "http://127.0.0.1:7890");
}

#[test]
fn a_partial_camel_case_payload_is_accepted_and_keeps_the_defaults_it_omits() {
    let settings: crate::core::storage::Settings = serde_json::from_value(json!({
        "theme": "system",
        "terminalHeight": 300,
        "toolchain": {"fridaOverride": "/opt/frida/bin/frida"},
    }))
    .expect("the wire payload decodes");

    assert_eq!(settings.theme, crate::core::storage::Theme::System);
    assert_eq!(settings.terminal_height, 300);
    assert_eq!(
        settings.toolchain.frida_override.as_deref(),
        Some("/opt/frida/bin/frida")
    );
    assert!(
        !settings.auto_preflight_before_inject,
        "an omitted flag keeps its default rather than failing the call"
    );

    let harness = Harness::new();
    let saved = settings_save(harness.state(), settings).expect("the settings are saved");
    assert_eq!(
        harness
            .state()
            .toolchain
            .config()
            .override_for(crate::core::toolchain::Tool::Frida)
            .map(|path| path.to_string_lossy().into_owned()),
        Some("/opt/frida/bin/frida".to_owned())
    );
    assert_eq!(saved.theme, crate::core::storage::Theme::System);
}

#[test]
fn a_blank_mirror_falls_back_to_the_default_instead_of_disabling_downloads() {
    let harness = Harness::new();
    let mut settings = settings_get(harness.state()).expect("settings always read");
    settings.mirror_base_url = "   ".to_owned();

    let saved = settings_save(harness.state(), settings).expect("the settings are saved");

    assert!(
        saved.mirror_base_url.starts_with("https://"),
        "a blank mirror would make every download unverifiable: {}",
        saved.mirror_base_url
    );
    assert_eq!(
        harness.state().toolchain.config().mirror_base_url,
        saved.mirror_base_url
    );
}

#[test]
fn an_out_of_range_terminal_height_is_clamped_rather_than_rejected() {
    let harness = Harness::new();
    let mut settings = settings_get(harness.state()).expect("settings always read");
    settings.terminal_height = 2;

    let saved = settings_save(harness.state(), settings).expect("the settings are saved");

    assert!(
        saved.terminal_height > 2,
        "the drawer keeps a usable minimum: {}",
        saved.terminal_height
    );
}
