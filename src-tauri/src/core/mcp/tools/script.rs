//! The script surface: the local library, the curated hub, and the `@frida-gui`
//! schema.
//!
//! An agent needs three things before it can inject: the script text, the
//! parameters the script declares, and a place to keep what it wrote. These six
//! tools are exactly that, and every one of them is a delegation onto
//! `storage::LocalScriptStore`, `script_hub`, or `script_params`.

use serde_json::{json, Value};

use crate::core::script_hub::{analyze_script_safety, ScriptHub, ScriptTemplate, CATEGORIES};
use crate::core::script_params;
use crate::core::storage::{LocalScript, ScriptSaveRequest};
use crate::error::AppError;

use super::super::Shared;
use super::{
    encode, flag, matches_query, ok, optional_str, params_error, require_str, string_list,
    ToolFuture,
};

tool_entries! {
    "list_local_scripts" => (
        "List the saved script library, favourites first. Filter with `query` (name, \
         description, or id), `tag`, or `favoritesOnly`. Source text is omitted unless \
         `includeSource` is true, which keeps a listing cheap; call get_local_script for one \
         script's full source and schema.",
        json!({
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "tag": {"type": "string", "description": "Keep scripts carrying this tag."},
                "favoritesOnly": {"type": "boolean", "default": false},
                "includeSource": {"type": "boolean", "default": false},
            },
            "additionalProperties": false,
        }),
        list_local
    ),
    "get_local_script" => (
        "Read one saved script by id: its metadata, its full source, and the parameter schema \
         its `@frida-gui` block declares (null for a legacy script). Pass the schema's values \
         to start_session.",
        json!({
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
            "additionalProperties": false,
        }),
        get_local
    ),
    "save_local_script" => (
        "Create or replace a saved script in the local library and return the stored record \
         plus its parsed schema. Omit `id` to create; pass an id to replace that script. \
         `name` and `source` are required; the source is capped at 2 MiB and keeps any \
         `@frida-gui` block it carries.",
        json!({
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Existing script to replace; omit to create."},
                "name": {"type": "string"},
                "source": {"type": "string"},
                "description": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 12},
                "favorite": {"type": "boolean", "default": false},
            },
            "required": ["name", "source"],
            "additionalProperties": false,
        }),
        save_local
    ),
    "delete_local_script" => (
        "Delete one saved script by id. Deleting an id that is already gone succeeds: there is \
         nothing left to remove.",
        json!({
            "type": "object",
            "properties": {"id": {"type": "string"}},
            "required": ["id"],
            "additionalProperties": false,
        }),
        delete_local
    ),
    "list_hub_templates" => (
        "List the curated Script Hub templates, in catalog order: id, name, category, \
         description, API generation, tags, parameter count, and the curated `safetyTier` \
         (`safe`, `moderate`, `high-noise`, `invasive`) with its one-sentence `safetyNotes`. \
         Filter with `query` or a `category` (`Diagnostics`, `Info`, `Java`, `Native`, \
         `Trace`, `Patch`, `Security`). Prefer the lowest tier that answers the question. \
         Source is omitted unless `includeSource` is true.",
        json!({
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "category": {"type": "string", "enum": ["Diagnostics", "Info", "Java", "Native", "Trace", "Patch", "Security"]},
                "includeSource": {"type": "boolean", "default": false},
            },
            "additionalProperties": false,
        }),
        list_hub
    ),
    "parse_script_params" => (
        "Parse a script's `@frida-gui` block and return its parameter schema (name, type, \
         default, description, required) without saving or running anything. `schema` is null \
         when the source declares no block. This is how you learn which `values` to pass to \
         start_session.",
        json!({
            "type": "object",
            "properties": {"source": {"type": "string"}},
            "required": ["source"],
            "additionalProperties": false,
        }),
        parse_params
    ),
}

/// `list_local_scripts`.
fn list_local<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let query = optional_str(arguments, "query");
        let tag = optional_str(arguments, "tag");
        let favorites_only = flag(arguments, "favoritesOnly", false);
        let include_source = flag(arguments, "includeSource", false);

        let scripts: Vec<Value> = shared
            .deps()
            .storage
            .scripts()
            .list()
            .iter()
            .filter(|script| !favorites_only || script.favorite)
            .filter(|script| match &query {
                None => true,
                Some(query) => {
                    matches_query(&script.name, query)
                        || matches_query(&script.description, query)
                        || script.id == *query
                }
            })
            .filter(|script| match &tag {
                None => true,
                Some(tag) => script
                    .tags
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(tag)),
            })
            .map(|script| script_json(script, include_source))
            .collect();

        ok(json!({"scripts": scripts, "count": scripts.len()}))
    })
}

/// `get_local_script`.
fn get_local<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let id = require_str(arguments, "id")?;
        let script = find(shared, id)?;
        let schema = script_params::parse(&script.source)?;

        ok(json!({
            "script": encode(&script),
            "schema": encode(&schema),
            "safety": encode(&analyze_script_safety(&script.source)),
        }))
    })
}

/// `save_local_script`.
fn save_local<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let name = require_str(arguments, "name")?;
        let source = require_str(arguments, "source")?;

        let request = ScriptSaveRequest {
            id: optional_str(arguments, "id").unwrap_or_default(),
            name: name.to_owned(),
            description: optional_str(arguments, "description").unwrap_or_default(),
            tags: string_list(arguments, "tags")?,
            favorite: flag(arguments, "favorite", false),
            source: source.to_owned(),
            origin: "local".to_owned(),
        };

        let saved = shared.deps().storage.scripts().save(request)?;
        let schema = script_params::parse(&saved.source)?;

        ok(json!({
            "script": encode(&saved),
            "schema": encode(&schema),
            "safety": encode(&analyze_script_safety(&saved.source)),
        }))
    })
}

/// `delete_local_script`.
fn delete_local<'a>(shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let id = require_str(arguments, "id")?;

        shared.deps().storage.scripts().delete(id)?;

        ok(json!({"deleted": id}))
    })
}

/// `list_hub_templates`.
fn list_hub<'a>(_shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let query = optional_str(arguments, "query");
        let category = optional_str(arguments, "category");
        let include_source = flag(arguments, "includeSource", false);

        if let Some(category) = &category {
            if !CATEGORIES.contains(&category.as_str()) {
                return Err(params_error(&format!(
                    "category must be one of: {}, not \"{category}\"",
                    CATEGORIES.join(", ")
                )));
            }
        }

        let templates: Vec<Value> = ScriptHub::list()
            .iter()
            .filter(|template| match &category {
                None => true,
                Some(category) => template.category == category.as_str(),
            })
            .filter(|template| match &query {
                None => true,
                Some(query) => {
                    matches_query(template.name, query)
                        || matches_query(template.description, query)
                        || matches_query(template.id, query)
                        || template.tags.iter().any(|tag| matches_query(tag, query))
                }
            })
            .map(|template| template_json(template, include_source))
            .collect();

        ok(json!({"templates": templates, "count": templates.len()}))
    })
}

/// `parse_script_params`.
fn parse_params<'a>(_shared: &'a Shared, arguments: &'a Value) -> ToolFuture<'a> {
    Box::pin(async move {
        let source = require_str(arguments, "source")?;
        let schema = script_params::parse(source)?;

        ok(json!({"schema": encode(&schema)}))
    })
}

/// One script by id, or the failure that names the id.
fn find(shared: &Shared, id: &str) -> Result<LocalScript, AppError> {
    shared
        .deps()
        .storage
        .scripts()
        .list()
        .into_iter()
        .find(|script| script.id == id)
        .ok_or_else(|| params_error(&format!("no saved script has the id {id}")))
}

/// One script as the listing renders it.
fn script_json(script: &LocalScript, include_source: bool) -> Value {
    let mut value = encode(script);
    if !include_source {
        if let Some(fields) = value.as_object_mut() {
            fields.insert(
                "source".to_owned(),
                Value::String(format!("[{} bytes]", script.source.len())),
            );
        }
    }

    value
}

/// One hub template as the listing renders it.
fn template_json(template: &ScriptTemplate, include_source: bool) -> Value {
    let mut value = encode(template);
    if !include_source {
        if let Some(fields) = value.as_object_mut() {
            fields.remove("source");
        }
    }

    value
}
