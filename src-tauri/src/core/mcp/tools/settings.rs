//! Workbench identity, settings, and the toolchain snapshot.
//!
//! These four tools are what an agent calls before it touches a device: they
//! answer "what version is this, what is configured, and is the host ready"
//! without a serial and without an `adb` spawn.

use serde_json::{json, Value};

use crate::core::script_hub::ScriptHub;
use crate::core::storage::Settings;
use crate::events::SessionState;

use super::super::Shared;
use super::{encode, ok, params_error, ToolFuture, REDACTED_TOKEN};

tool_entries! {
    "get_workbench_status" => (
        "Report the workbench version, the pinned Frida version, the MCP endpoint, and how \
         many sessions, scripts, and profiles exist. Call this first to confirm the app is \
         the one you expect; it touches no device and spawns no process.",
        json!({"type": "object", "properties": {}, "additionalProperties": false}),
        status
    ),
    "get_settings" => (
        "Read the persisted preferences: tool overrides, mirror, proxy, managed directory, \
         theme, the built-in MCP server block, and the `connection` block (mode, remoteHost, \
         token). Both `mcp.authToken` and `connection.token` are redacted; a secret is \
         visible only in the workbench settings panel, and an empty one reports as empty so \
         you can tell whether one is configured.",
        json!({"type": "object", "properties": {}, "additionalProperties": false}),
        get_settings
    ),
    "update_settings" => (
        "Merge a partial settings object into the persisted preferences and apply it: tool \
         overrides, mirror, proxy, managedDir, theme, terminalHeight, \
         autoPreflightBeforeInject, the `logging` block (mode, customDir, maxFileMb), the `mcp` \
         block (enabled, port, requireAuth, authToken), and the `connection` block (mode, \
         remoteHost, token). Omitted fields keep their current value, and a secret read back \
         as \"[redacted]\" is kept rather than overwritten. `connection.mode` is `usb`, \
         `remote`, or `gadget`; a Gadget defaults to 127.0.0.1:27042 and needs no serial at \
         all. Returns the saved, redacted settings.",
        json!({
            "type": "object",
            "properties": {
                "toolchain": {
                    "type": "object",
                    "description": "Explicit tool paths; `adbOverride` and `fridaOverride`.",
                    "properties": {
                        "adbOverride": {"type": ["string", "null"]},
                        "fridaOverride": {"type": ["string", "null"]},
                    },
                    "additionalProperties": false,
                },
                "managedDir": {"type": "string", "description": "Managed tool directory; empty means system only."},
                "mirrorBaseUrl": {"type": "string", "description": "Base URL for managed downloads."},
                "proxyUrl": {"type": "string", "description": "Explicit download proxy; empty uses the system proxy."},
                "theme": {"type": "string", "enum": ["dark", "light", "system"]},
                "terminalHeight": {"type": "integer", "minimum": 120, "maximum": 800},
                "autoPreflightBeforeInject": {"type": "boolean"},
                "logging": {
                    "type": "object",
                    "description": "Whether each session's complete output is also written to a file. `off` keeps it in memory and the terminal only.",
                    "properties": {
                        "mode": {"type": "string", "enum": ["off", "app_dir", "custom_dir"], "description": "`off`, the app's own logs directory, or `customDir`."},
                        "customDir": {"type": "string", "description": "Directory a `custom_dir` mode writes into; blank falls back to the app directory."},
                        "maxFileMb": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Cap on one session log file, in megabytes."},
                    },
                    "additionalProperties": false,
                },
                "connection": {
                    "type": "object",
                    "properties": {
                        "mode": {"type": "string", "enum": ["usb", "remote", "gadget"], "description": "How sessions connect: a USB serial, a remote frida-server, or a frida-gadget embedded in the app (default endpoint 127.0.0.1:27042; no adb, no root, no server binary; attach only)."},
                        "remoteHost": {"type": "string", "description": "Remote frida-server or Gadget host:port, e.g. 127.0.0.1:7891 or 127.0.0.1:27042."},
                        "token": {"type": "string", "description": "Optional Frida --token; pass empty string to clear."},
                    },
                    "additionalProperties": false,
                },
                "mcp": {
                    "type": "object",
                    "properties": {
                        "enabled": {"type": "boolean", "description": "Start the server when the app opens."},
                        "port": {"type": "integer", "minimum": 1024, "maximum": 65535},
                        "requireAuth": {"type": "boolean"},
                        "authToken": {"type": "string", "description": "Blank keeps the token in force."},
                    },
                    "additionalProperties": false,
                },
            },
            "additionalProperties": false,
        }),
        update_settings
    ),
    "get_toolchain_snapshot" => (
        "Report every tool this app resolves (`adb`, `frida`, `frida-ps`), the binding each \
         one landed on, the source (`override`, `path`, `managed`, `app-dir`), and the \
         probe failure when it did not resolve. Both `adb` and `frida` must be ready before \
         any device call can work.",
        json!({"type": "object", "properties": {}, "additionalProperties": false}),
        toolchain_snapshot
    ),
}

/// `get_workbench_status`.
fn status<'a>(shared: &'a Shared, _arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move { ok(status_value(shared)) })
}

/// The workbench status payload, shared with the `frida://workbench/status`
/// resource so the tool and the resource can never report different numbers.
pub(crate) fn status_value(shared: &Shared) -> Value {
    let deps = shared.deps();
    let settings = deps.storage.settings().get();
    let sessions = deps.frida.list();
    let running = sessions
        .iter()
        .filter(|session| {
            matches!(
                session.state,
                SessionState::Starting | SessionState::Running
            )
        })
        .count();
    let status = shared.status();

    json!({
        "app": {
            "name": "Frida GUI Helper",
            "version": deps.app_version,
            "fridaTargetVersion": deps.frida_target_version,
            "platform": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "mcp": {
            "running": status.running,
            "endpointUrl": status.endpoint_url,
            "port": status.port,
            "requireAuth": status.require_auth,
            "toolCount": status.tool_count,
            "totalCalls": status.total_calls,
            "lastTool": status.last_tool,
            "lastCallAt": status.last_call_at,
            "lastError": status.last_error,
        },
        "sessions": {"total": sessions.len(), "running": running},
        "scripts": {
            "local": deps.storage.scripts().list().len(),
            "hub": ScriptHub::list().len(),
        },
        "profiles": deps.storage.profiles().list().len(),
        "settings": {
            "theme": settings.theme.as_str(),
            "mcpEnabled": settings.mcp.enabled,
            "autoPreflightBeforeInject": settings.auto_preflight_before_inject,
            "connectionMode": settings.connection.mode.as_str(),
        },
    })
}

/// `get_settings`.
fn get_settings<'a>(shared: &'a Shared, _arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let settings = shared.deps().storage.settings().get();

        ok(redacted(&settings))
    })
}

/// `update_settings`.
fn update_settings<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let current = deps.storage.settings().get();

        let mut merged = encode(&current);
        merge(&mut merged, arguments);
        let mut next: Settings = serde_json::from_value(merged)
            .map_err(|error| params_error(&format!("the settings payload is invalid: {error}")))?;

        // A client that saves the settings it read back holds the redaction
        // marker, not the token. Keeping the token in force is the only reading
        // that cannot lock the agent out of its own endpoint.
        if next.mcp.auth_token.trim().is_empty() || next.mcp.auth_token == REDACTED_TOKEN {
            next.mcp.auth_token = current.mcp.auth_token.clone();
        }

        // The remote token is the same kind of secret: the marker keeps the one
        // in force, while an explicit empty string is how a caller clears it.
        if next.connection.token.trim() == REDACTED_TOKEN {
            next.connection.token = current.connection.token.clone();
        }

        let saved = (deps.save_settings)(&next)?;
        shared.set_auth(saved.mcp.require_auth, saved.mcp.auth_token.clone());

        // The listener's own settings only change on the next start, and saying so
        // is better than letting a client believe `enabled: false` took effect.
        let restart_required = saved.mcp.enabled != shared.is_running();

        ok(json!({
            "settings": redacted(&saved),
            "mcp": {
                "enabled": saved.mcp.enabled,
                "running": shared.is_running(),
                "endpointUrl": shared.endpoint_url(),
                "requireAuth": saved.mcp.require_auth,
                "restartRequired": restart_required,
                "hint": if restart_required {
                    "The MCP listener starts or stops with the app; the saved value is used on the next start."
                } else {
                    ""
                },
            },
        }))
    })
}

/// `get_toolchain_snapshot`.
fn toolchain_snapshot<'a>(shared: &'a Shared, _arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move { ok(encode(&shared.deps().toolchain.snapshot())) })
}

/// Merges `patch` into `target`, recursively for objects, and refuses a patch
/// that is not an object.
fn merge(target: &mut Value, patch: &Value) {
    let (Some(target), Some(patch)) = (target.as_object_mut(), patch.as_object()) else {
        return;
    };

    for (key, value) in patch {
        match (target.get_mut(key), value) {
            (Some(existing @ Value::Object(_)), Value::Object(_)) => merge(existing, value),
            _ => {
                target.insert(key.clone(), value.clone());
            }
        }
    }
}

/// The settings with every secret replaced by [`REDACTED_TOKEN`].
///
/// An empty secret stays empty: a caller has to be able to tell "a token is
/// configured" from "none is" without being able to read it.
fn redacted(settings: &Settings) -> Value {
    let mut value = encode(settings);

    if let Some(mcp) = value.get_mut("mcp").and_then(Value::as_object_mut) {
        redact_field(mcp, "authToken");
    }
    if let Some(connection) = value.get_mut("connection").and_then(Value::as_object_mut) {
        redact_field(connection, "token");
    }

    value
}

/// Replaces one non-empty string field with the redaction marker.
fn redact_field(block: &mut serde_json::Map<String, Value>, field: &str) {
    if block
        .get(field)
        .and_then(Value::as_str)
        .is_some_and(|secret| !secret.is_empty())
    {
        block.insert(field.to_owned(), Value::String(REDACTED_TOKEN.to_owned()));
    }
}
