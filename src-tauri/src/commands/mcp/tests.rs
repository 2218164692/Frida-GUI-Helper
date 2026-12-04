//! Contract tests for the MCP commands.
//!
//! The listener is real on purpose: a fake would prove nothing about the one
//! thing these commands own — that a start binds, a stop releases the port, and a
//! rotated token is both persisted and redacted. Every test picks its own
//! ephemeral port so a suite run never collides with a desktop workbench, and
//! every test that starts a listener stops it before it ends.

use serde_json::{json, Value};

use crate::commands::test_support::{field, wire_keys, Harness};
use crate::core::storage::DEFAULT_MCP_PORT;

/// A loopback port the OS just handed out, released before the server binds it.
///
/// `McpConfig { port: 0 }` would let the OS choose, but the command's own
/// validation refuses a port below 1024, so the test asks the OS first and then
/// starts on what it answered.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("an ephemeral loopback port");
    let port = listener
        .local_addr()
        .expect("the bound address reports its port")
        .port();
    drop(listener);

    port
}

#[test]
fn mcp_status_reports_the_wire_shape_the_panel_mirrors() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let status: Value = ipc.invoke("mcp_status", json!({}));

    assert_eq!(
        wire_keys(&status),
        [
            "authToken",
            "endpointUrl",
            "host",
            "lastCallAt",
            "lastError",
            "lastTool",
            "port",
            "requireAuth",
            "running",
            "toolCount",
            "totalCalls",
        ]
    );
    assert_eq!(field(&status, "running"), &json!(false));
    assert_eq!(field(&status, "host"), &json!("127.0.0.1"));
    assert_eq!(field(&status, "port"), &json!(DEFAULT_MCP_PORT));
    assert_eq!(
        field(&status, "endpointUrl"),
        &json!(format!("http://127.0.0.1:{DEFAULT_MCP_PORT}/mcp"))
    );
    assert_eq!(field(&status, "requireAuth"), &json!(true));
    assert_eq!(field(&status, "totalCalls"), &json!(0));
    assert_eq!(field(&status, "lastTool"), &json!(null));
    assert_eq!(field(&status, "lastCallAt"), &json!(null));
    assert_eq!(field(&status, "lastError"), &json!(null));
    assert!(
        field(&status, "toolCount").as_u64().unwrap_or(0) > 10,
        "the surface offers the workbench modules as tools"
    );
}

#[test]
fn mcp_start_binds_the_requested_port_and_persists_what_it_overrode() {
    let harness = Harness::new();
    let port = free_port();
    let ipc = harness.dispatch();

    let status: Value = ipc.invoke(
        "mcp_start",
        json!({"port": port, "requireAuth": false, "enabled": true}),
    );

    assert_eq!(field(&status, "running"), &json!(true));
    assert_eq!(field(&status, "port"), &json!(port));
    assert_eq!(
        field(&status, "endpointUrl"),
        &json!(format!("http://127.0.0.1:{port}/mcp"))
    );
    assert_eq!(field(&status, "requireAuth"), &json!(false));

    let persisted = harness.state().settings();
    assert_eq!(persisted.mcp.port, port);
    assert!(!persisted.mcp.require_auth);
    assert!(persisted.mcp.enabled);

    let stopped: Value = ipc.invoke("mcp_stop", json!({}));
    assert_eq!(field(&stopped, "running"), &json!(false));
}

#[test]
fn mcp_start_without_a_request_binds_the_stored_settings() {
    let harness = Harness::new();
    let port = free_port();

    {
        let mut settings = harness.state().settings();
        settings.mcp.port = port;
        harness
            .state()
            .save_settings(&settings)
            .expect("the port is persisted");
    }

    let ipc = harness.dispatch();
    // `null` is the exact body the panel sends when it starts on the stored
    // settings: `Option<McpStartRequest>` must read it as "no overrides".
    let status: Value = ipc.invoke("mcp_start", Value::Null);

    assert_eq!(field(&status, "running"), &json!(true));
    assert_eq!(field(&status, "port"), &json!(port));

    let stopped: Value = ipc.invoke("mcp_stop", json!({}));
    assert_eq!(field(&stopped, "running"), &json!(false));
}

#[test]
fn mcp_start_refuses_a_port_an_unprivileged_process_cannot_bind() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let error = ipc.invoke_error("mcp_start", json!({"port": 80}));

    assert_eq!(field(&error, "code"), &json!("params_invalid"));
    assert!(
        field(&error, "message")
            .as_str()
            .unwrap_or_default()
            .contains("1024"),
        "the failure names the range"
    );
    assert_eq!(
        harness.state().settings().mcp.port,
        DEFAULT_MCP_PORT,
        "a refused port is never written"
    );
    assert!(!harness.state().mcp.status().running);
}

#[test]
fn mcp_stop_reports_a_stopped_server_and_is_idempotent() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let first: Value = ipc.invoke("mcp_stop", json!({}));
    let second: Value = ipc.invoke("mcp_stop", json!({}));

    assert_eq!(field(&first, "running"), &json!(false));
    assert_eq!(field(&second, "running"), &json!(false));
    assert_eq!(field(&second, "port"), &json!(DEFAULT_MCP_PORT));
}

#[test]
fn mcp_rotate_token_mints_persists_and_redacts_the_new_secret() {
    let harness = Harness::new();
    let ipc = harness.dispatch();

    let before = harness.state().mcp.status().auth_token;
    let rotated: Value = ipc.invoke("mcp_rotate_token", json!({}));
    let after = field(&rotated, "authToken")
        .as_str()
        .expect("the status carries the token in force")
        .to_owned();

    assert_ne!(after, before, "rotation mints a different token");
    assert_eq!(after.len(), 32);
    assert!(after.chars().all(|c| c.is_ascii_hexdigit()));

    let state = harness.state();
    assert_eq!(state.settings().mcp.auth_token, after, "the file has it");
    assert_eq!(
        state.mcp.status().auth_token,
        after,
        "the live policy has it"
    );
    assert!(
        state.logs().secrets().contains(&after),
        "the new token is registered with the redactor"
    );
}
