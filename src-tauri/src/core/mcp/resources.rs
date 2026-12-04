//! The four resources and two prompts the MCP surface publishes
//! (ARCHITECTURE §4.13).
//!
//! A resource is read-only state an agent can open without deciding to run
//! anything; a prompt is a starting script for a workflow. Both are thin: they
//! render what a store or the session registry already holds, which means the
//! MCP client can never see a different truth than the workbench window.

use serde_json::{json, Value};

use crate::core::script_hub::ScriptHub;
use crate::core::storage::LocalScript;

use super::tools;
use super::Shared;

/// One resource this server exposes.
struct Resource {
    uri: &'static str,
    name: &'static str,
    description: &'static str,
}

/// Every resource, in the order `resources/list` publishes them.
const RESOURCES: [Resource; 4] = [
    Resource {
        uri: "frida://workbench/status",
        name: "Workbench status",
        description: "App version, pinned Frida version, MCP endpoint, session counts, and the settings that matter before a run.",
    },
    Resource {
        uri: "frida://scripts/local",
        name: "Local scripts",
        description: "The saved script library: id, name, description, tags, favourite, and size. Source is read with get_local_script.",
    },
    Resource {
        uri: "frida://scripts/hub",
        name: "Script Hub catalog",
        description: "The curated templates: id, name, category, description, API generation, tags, and parameter count.",
    },
    Resource {
        uri: "frida://sessions",
        name: "Sessions",
        description: "Every known Frida session with its state, target, and retained line count.",
    },
];

/// The `resources/list` payload.
pub(crate) fn list() -> Vec<Value> {
    RESOURCES
        .iter()
        .map(|resource| {
            json!({
                "uri": resource.uri,
                "name": resource.name,
                "description": resource.description,
                "mimeType": "application/json",
            })
        })
        .collect()
}

/// The body of one resource.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for a URI this server does not
/// publish, so the client learns which ones exist rather than receiving nothing.
pub(crate) async fn read(shared: &Shared, uri: &str) -> Result<String, crate::error::AppError> {
    let value = match uri {
        "frida://workbench/status" => super::tools::workbench_status(shared),
        "frida://scripts/local" => {
            let scripts: Vec<Value> = shared
                .deps()
                .storage
                .scripts()
                .list()
                .iter()
                .map(script_brief)
                .collect();
            json!({"scripts": scripts, "count": scripts.len()})
        }
        "frida://scripts/hub" => {
            let templates: Vec<Value> = ScriptHub::list().iter().map(template_brief).collect();
            json!({"templates": templates, "count": templates.len()})
        }
        "frida://sessions" => {
            let sessions = shared.deps().frida.list();
            json!({"sessions": encode(&sessions), "count": sessions.len()})
        }
        other => {
            let published = RESOURCES
                .iter()
                .map(|resource| resource.uri)
                .collect::<Vec<&str>>()
                .join(", ");
            return Err(tools::params_error(&format!(
                "unknown resource {other}; this server publishes {published}"
            )));
        }
    };

    Ok(value.to_string())
}

/// The `prompts/list` payload.
pub(crate) fn prompts() -> Vec<Value> {
    vec![
        json!({
            "name": "frida_setup_and_verify",
            "description": "Bring one device from \"attached\" to \"ready to inject\": check the host toolchain, run the pre-flight report, repair what failed, and start frida-server.",
            "arguments": [
                {"name": "serial", "description": "Device serial from list_devices.", "required": true},
            ],
        }),
        json!({
            "name": "frida_hook_and_observe",
            "description": "Inject a script into one target, collect its output, and stop it: the shortest path from a chosen script to observed evidence.",
            "arguments": [
                {"name": "serial", "description": "Device serial from list_devices.", "required": true},
                {"name": "target", "description": "A package name, process name, or pid.", "required": true},
                {"name": "scriptId", "description": "Id of a saved local script; omit to start from a hub template.", "required": false},
            ],
        }),
    ]
}

/// One rendered prompt.
///
/// # Errors
///
/// [`crate::error::ErrorCode::ParamsInvalid`] for an unknown prompt or a missing
/// required argument.
pub(crate) fn prompt(name: &str, arguments: &Value) -> Result<Value, crate::error::AppError> {
    let text = match name {
        "frida_setup_and_verify" => setup_prompt(argument(arguments, "serial")?),
        "frida_hook_and_observe" => hook_prompt(
            argument(arguments, "serial")?,
            argument(arguments, "target")?,
            optional_argument(arguments, "scriptId"),
        ),
        other => {
            return Err(tools::params_error(&format!(
                "unknown prompt {other}; this server publishes frida_setup_and_verify and frida_hook_and_observe"
            )))
        }
    };

    Ok(json!({
        "description": name,
        "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
    }))
}

/// The setup workflow, with the serial already substituted.
fn setup_prompt(serial: &str) -> String {
    format!(
        "Bring device {serial} to \"ready to inject\", in order:\n\
         1. get_toolchain_snapshot — both `adb` and `frida` must be ready; if either is not, \
         report the probe failure and stop.\n\
         2. run_preflight with serial {serial} — read every check and every advisory, not only \
         `ready`; `target-version-drift` and the packaging advisory are informational.\n\
         3. For each failed check, call repair_preflight with its id and serial {serial}. \
         A `server_binary` or `server` failure installs the matching artifact and restarts the \
         server; report the artifact version it chose.\n\
         4. get_server_status with serial {serial} — confirm `running` and `versionMatch`; \
         omitting `remotePath` is what lets the tool auto-discover the matching on-device \
         `frida-server*` binary.\n\
         5. List the target: list_apps or list_processes with serial {serial}.\n\
         Report what each step returned, and stop at the first step that could not be \
         finished instead of inventing a workaround."
    )
}

/// The hook-and-observe workflow, with the target already substituted.
fn hook_prompt(serial: &str, target: &str, script: Option<&str>) -> String {
    let script_step = match script {
        Some(id) => format!(
            "2. get_local_script with id {id} — read the source, the `@frida-gui` schema it \
             declares, and its `safety` tier. Fill every required parameter."
        ),
        None => "2. list_hub_templates — choose the template that answers the question by its \
                 `safetyTier` (prefer `safe` or `moderate`), then read its schema with \
                 parse_script_params. Fill every required parameter."
            .to_owned(),
    };

    format!(
        "Hook {target} on device {serial} and observe the result, in order:\n\
         1. get_server_status with serial {serial} — if it is not ready, run \
         start_frida_server first and say so. inspect_apk_protections with serial {serial} \
         and the target package tells you whether a packer or dex-protector hides the app's \
         classes; when `safeToHookAppClasses` is false, follow its hook advice instead of \
         writing Java.use calls that cannot resolve.\n\
         {script_step}\n\
         3. run_and_collect_logs with serial {serial}, mode `attach` (or `spawn` for a \
         package), targetKind and target `{target}`, the script, and its values. Use \
         waitMs between 3000 and 10000 so slow hooks have time to report, and use `regex`, \
         `excludeRegex`, `dedupe`, and `aggregate` to keep the evidence readable. Do not \
         start a second session on a target that already has one: call_rpc or \
         eval_in_session asks the live session a new question, and restart_session re-injects \
         a changed script.\n\
         4. If the output is empty, call read_session_logs with the session id, a waitMs of \
         5000, and `includeMeta` only when you suspect the runner is the problem. If the \
         session failed, read its `crashEvidence` or call collect_crash_evidence before \
         concluding anything.\n\
         5. stop_session with the session id when the evidence is collected, and summarise \
         what the lines actually showed — including lines that contradict the expectation."
    )
}

/// A required prompt argument.
fn argument<'a>(arguments: &'a Value, key: &str) -> Result<&'a str, crate::error::AppError> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| tools::params_error(&format!("prompt argument {key} is required")))
}

/// An optional prompt argument.
fn optional_argument<'a>(arguments: &'a Value, key: &str) -> Option<&'a str> {
    arguments
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// One script as a resource lists it.
fn script_brief(script: &LocalScript) -> Value {
    json!({
        "id": script.id,
        "name": script.name,
        "description": script.description,
        "tags": script.tags,
        "favorite": script.favorite,
        "origin": script.origin,
        "bytes": script.source.len(),
        "updatedAt": script.updated_at,
        "lastUsedAt": script.last_used_at,
    })
}

/// One hub template as a resource lists it.
fn template_brief(template: &crate::core::script_hub::ScriptTemplate) -> Value {
    json!({
        "id": template.id,
        "name": template.name,
        "category": template.category,
        "description": template.description,
        "apiGeneration": template.api_generation,
        "tags": template.tags,
        "parameterCount": template.parameter_count,
        "bytes": template.source.len(),
        "safetyTier": template.safety_tier,
        "safetyNotes": template.safety_notes,
    })
}

/// Serialises borrowed records into a JSON array.
fn encode<T: serde::Serialize>(values: &[T]) -> Value {
    serde_json::to_value(values).unwrap_or_else(|_| Value::Array(Vec::new()))
}
