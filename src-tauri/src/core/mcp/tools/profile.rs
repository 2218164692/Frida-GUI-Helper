//! Run profiles: the saved configuration a run can be repeated from.
//!
//! A profile is the durable half of an injection: the device, the target, the
//! mode, the script, and the values. These two tools let an agent save what
//! worked and list what already exists, so a repeat run does not depend on the
//! conversation still being in context.
//!
//! Two checks make the store trustworthy rather than merely convenient.
//! `list_profiles` can annotate each profile with whether its target still
//! exists — one device listing and one process/app listing per unique serial, so
//! a hundred profiles cost two `adb` calls per device, never two per profile —
//! and `save_profile` validates `variables` against the script's `@frida-gui`
//! schema before the profile is written, so an invalid value cannot survive to
//! fail at injection time.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use crate::core::adb::Device;
use crate::core::script_hub::ScriptHub;
use crate::core::script_params;
use crate::core::storage::{Profile, ProfileSaveRequest};
use crate::error::AppError;

use super::super::{McpDeps, Shared};
use super::{encode, flag, ok, optional_str, params_error, require_str, string_list, ToolFuture};

tool_entries! {
    "list_profiles" => (
        "List every saved run profile with its device, target, mode, script name, variables, \
         and timestamps. The most recently run profile is the one a one-click launch would \
         repeat. Source is replaced with its byte count unless `includeSource` is true, and \
         `serial` keeps one device's profiles. With `checkTargetValidity` each profile gains \
         `targetValidity: {valid, reason}`: whether its device is still attached, its pid still \
         runs, its package is still installed, or its process name still matches — resolved \
         once per device, not once per profile.",
        json!({
            "type": "object",
            "properties": {
                "includeSource": {"type": "boolean", "default": false},
                "serial": {"type": "string", "description": "Keep profiles saved against this device serial."},
                "checkTargetValidity": {"type": "boolean", "default": false},
            },
            "additionalProperties": false,
        }),
        list_profiles
    ),
    "save_profile" => (
        "Create or replace a run profile. `name`, `deviceSerial`, and `target` are required; \
         omit `id` to create one. `scriptSource`, `scriptId`, `variables`, and `serverPath` \
         record what the run needs, so the same configuration can be launched again without \
         the conversation. When the script — the given source, or the local script / Script Hub \
         template named by `scriptId` — declares a `@frida-gui` schema and `variables` are \
         supplied, every value is validated against it first, so a number that is not a number \
         is refused now rather than at injection time.",
        json!({
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Existing profile to replace; omit to create."},
                "name": {"type": "string"},
                "deviceSerial": {"type": "string"},
                "target": {"type": "string"},
                "mode": {"type": "string", "enum": ["attach", "spawn"]},
                "targetKind": {"type": "string", "enum": ["pid", "package", "name"]},
                "packageName": {"type": "string"},
                "scriptName": {"type": "string"},
                "scriptSource": {"type": "string"},
                "scriptId": {"type": "string", "description": "A saved local script or Script Hub template id."},
                "variables": {"type": "object", "description": "String values for the script's parameters."},
                "serverPath": {"type": "string"},
                "extraArgs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 64,
                    "description": "Extra Frida CLI flags the profile runs with, e.g. [\"--runtime=v8\"].",
                },
            },
            "required": ["name", "deviceSerial", "target"],
            "additionalProperties": false,
        }),
        save_profile
    ),
}

/// `list_profiles`.
fn list_profiles<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let include_source = flag(arguments, "includeSource", false);
        let serial = optional_str(arguments, "serial");
        let check = flag(arguments, "checkTargetValidity", false);

        let profiles: Vec<Profile> = deps
            .storage
            .profiles()
            .list()
            .into_iter()
            .filter(|profile| {
                serial
                    .as_deref()
                    .map_or(true, |serial| profile.device_serial == serial)
            })
            .collect();

        // One listing per device, never one per profile: a saved set is usually
        // many profiles against one phone, and the phone is the slow part.
        let mut facts: BTreeMap<String, DeviceFacts> = BTreeMap::new();
        if check {
            let devices = deps.adb.devices().await.unwrap_or_default();
            let serials: BTreeSet<&str> = profiles
                .iter()
                .map(|profile| profile.device_serial.trim())
                .filter(|serial| !serial.is_empty())
                .collect();

            for serial in serials {
                facts.insert(
                    serial.to_owned(),
                    device_facts(deps, &devices, serial).await,
                );
            }
        }

        let rendered: Vec<Value> = profiles
            .iter()
            .map(|profile| {
                let mut value = profile_json(profile, include_source);
                if check {
                    let known = facts.get(profile.device_serial.trim());
                    value["targetValidity"] = target_validity(profile, known);
                }
                value
            })
            .collect();

        ok(json!({"profiles": rendered, "count": rendered.len()}))
    })
}

/// `save_profile`.
fn save_profile<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let deps = shared.deps();
        let name = require_str(arguments, "name")?;
        let device_serial = require_str(arguments, "deviceSerial")?;
        let target = require_str(arguments, "target")?;

        let request = ProfileSaveRequest {
            id: optional_str(arguments, "id").unwrap_or_default(),
            name: name.to_owned(),
            device_serial: device_serial.to_owned(),
            package_name: optional_str(arguments, "packageName").unwrap_or_default(),
            target: target.to_owned(),
            mode: optional_str(arguments, "mode").unwrap_or_default(),
            target_kind: optional_str(arguments, "targetKind").unwrap_or_default(),
            script_name: optional_str(arguments, "scriptName").unwrap_or_default(),
            script_source: optional_str(arguments, "scriptSource").unwrap_or_default(),
            script_id: optional_str(arguments, "scriptId").unwrap_or_default(),
            variables: variables(arguments)?,
            server_path: optional_str(arguments, "serverPath").unwrap_or_default(),
            extra_args: string_list(arguments, "extraArgs")?,
        };

        validate_variables(deps, &request)?;

        let saved = deps.storage.profiles().save(request)?;

        ok(json!({"profile": encode(&saved)}))
    })
}

/// What one device reported, so validity never costs a query per profile.
struct DeviceFacts {
    /// The transport state (`device`, `offline`, …); `None` when unattached.
    state: Option<String>,
    /// Running `(pid, name)` pairs.
    processes: Vec<(u32, String)>,
    /// Installed package names, system packages included.
    packages: Vec<String>,
}

/// Reads one device's processes and packages, once.
async fn device_facts(deps: &McpDeps, devices: &[Device], serial: &str) -> DeviceFacts {
    let Some(device) = devices.iter().find(|device| device.serial == serial) else {
        return DeviceFacts {
            state: None,
            processes: Vec::new(),
            packages: Vec::new(),
        };
    };

    if !device.is_authorized {
        return DeviceFacts {
            state: Some(device.state.clone()),
            processes: Vec::new(),
            packages: Vec::new(),
        };
    }

    let processes = deps
        .adb
        .processes(serial)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|process| (process.pid, process.name))
        .collect();
    let packages = deps
        .adb
        .apps(serial, true)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|app| app.package)
        .collect();

    DeviceFacts {
        state: Some(device.state.clone()),
        processes,
        packages,
    }
}

/// Whether a profile's target still exists on its device.
fn target_validity(profile: &Profile, facts: Option<&DeviceFacts>) -> Value {
    let serial = profile.device_serial.trim();
    let Some(facts) = facts else {
        return invalid(format!("device {serial} is no longer attached"));
    };

    match facts.state.as_deref() {
        None => return invalid(format!("device {serial} is no longer attached")),
        Some(state) if state != "device" => {
            return invalid(format!("device {serial} is {state}"));
        }
        Some(_) => {}
    }

    let target = profile.target.trim();
    match target_kind(profile) {
        "pid" => {
            let Ok(pid) = target.parse::<u32>() else {
                return invalid(format!("{target} is not a pid"));
            };
            if facts.processes.is_empty() {
                return unknown("the device's process list is unavailable");
            }
            if facts.processes.iter().any(|(known, _)| *known == pid) {
                valid(format!("pid {pid} is running"))
            } else {
                invalid(format!("pid {pid} is not running"))
            }
        }
        "package" => {
            let package = if profile.package_name.trim().is_empty() {
                target
            } else {
                profile.package_name.trim()
            };
            if facts.packages.is_empty() {
                return unknown("the device's package list is unavailable");
            }
            if facts.packages.iter().any(|known| known == package) {
                valid(format!("{package} is installed"))
            } else {
                invalid(format!("{package} is not installed"))
            }
        }
        _ => {
            if facts.processes.is_empty() {
                return unknown("the device's process list is unavailable");
            }
            if facts.processes.iter().any(|(_, name)| name == target) {
                valid(format!("{target} is running"))
            } else {
                invalid(format!("no running process is named {target}"))
            }
        }
    }
}

/// Which question a profile's target asks: `pid`, `package`, or `name`.
fn target_kind(profile: &Profile) -> &'static str {
    match profile.target_kind.trim() {
        "pid" => "pid",
        "package" => "package",
        "name" => "name",
        _ => {
            if profile.target.trim().parse::<u32>().is_ok() {
                "pid"
            } else if !profile.package_name.trim().is_empty()
                || profile.mode.trim().eq_ignore_ascii_case("spawn")
            {
                "package"
            } else {
                "name"
            }
        }
    }
}

fn valid(reason: String) -> Value {
    json!({"valid": true, "reason": reason})
}

fn invalid(reason: String) -> Value {
    json!({"valid": false, "reason": reason})
}

fn unknown(reason: &str) -> Value {
    json!({"valid": true, "reason": reason})
}

/// One profile as the listing renders it.
fn profile_json(profile: &Profile, include_source: bool) -> Value {
    let mut value = encode(profile);
    if !include_source {
        if let Some(fields) = value.as_object_mut() {
            fields.insert(
                "scriptSource".to_owned(),
                Value::String(if profile.script_source.is_empty() {
                    String::new()
                } else {
                    format!("[{} bytes]", profile.script_source.len())
                }),
            );
        }
    }

    value
}

/// Validates `variables` against the schema the profile's script declares.
///
/// A profile is the durable copy of a form, so a value the form would have
/// refused must not be written to disk: the failure belongs next to the save,
/// while the caller still has the mistaken value in context.
fn validate_variables(deps: &McpDeps, request: &ProfileSaveRequest) -> Result<(), AppError> {
    if request.variables.is_empty() {
        return Ok(());
    }
    let Some(source) = script_source(deps, request) else {
        return Ok(());
    };
    let Some(schema) = script_params::parse(&source)? else {
        return Ok(());
    };

    script_params::coerce_string_values(&schema, &request.variables)?;

    Ok(())
}

/// The script source a profile save refers to, when it names one.
fn script_source(deps: &McpDeps, request: &ProfileSaveRequest) -> Option<String> {
    if !request.script_source.trim().is_empty() {
        return Some(request.script_source.clone());
    }

    let id = request.script_id.trim();
    if id.is_empty() {
        return None;
    }

    if let Some(script) = deps
        .storage
        .scripts()
        .list()
        .into_iter()
        .find(|script| script.id == id)
    {
        return Some(script.source);
    }

    ScriptHub::get(id).map(|template| template.source.to_owned())
}

/// The `variables` object, flattened to the `String` values a profile stores.
fn variables(arguments: &Value) -> Result<BTreeMap<String, String>, AppError> {
    let Some(value) = arguments.get("variables") else {
        return Ok(BTreeMap::new());
    };
    if value.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(fields) = value.as_object() else {
        return Err(params_error("variables must be an object of string values"));
    };

    fields
        .iter()
        .map(|(key, value)| {
            // A number or a boolean is a value the user typed into a form; a
            // profile stores strings, so it is rendered the way the form shows it.
            let rendered = match value {
                Value::String(text) => text.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            };

            Ok((key.clone(), rendered))
        })
        .collect()
}
