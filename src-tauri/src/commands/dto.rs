//! Request DTOs and the response adapters the wire contract needs.
//!
//! Every type here is transport, not behaviour: it exists so a request arrives as
//! a typed value instead of an untyped map, and so the JSON field names are
//! declared once, in camelCase, next to the command that reads them
//! (docs/ARCHITECTURE.md §6.1).
//!
//! Response DTOs are mostly the core modules' own serialisable values — `Device`,
//! `SessionInfo`, `Profile`, `Settings` — because a second copy of a shape that
//! already crosses no boundary would be a pass-through. Only the shapes that the
//! core keeps internal (`ImportedScript`, `PreflightContext`, `BundleRequest`,
//! `DeviceReport`) get an adapter, and each one is a field-for-field mapping.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::adb::DevicePlatform;
use crate::core::diagnostics::DeviceReport;
use crate::core::frida::{InjectMode, StartRequest, TargetKind};
use crate::core::preflight::{
    InjectionMode, PreflightContext, Target, TargetKind as PreflightTargetKind,
};
use crate::core::script_params::ParamValues;
use crate::core::storage::{
    ImportedScript, ResolvedConnection, ScriptSaveRequest, DEFAULT_GADGET_HOST,
    DEFAULT_GADGET_TARGET,
};
use crate::error::AppError;

/// `toolchain_set_override`: which tool, and where it lives.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainSetOverrideRequest {
    /// `adb` or `frida`; `frida-ps` is resolved beside the CLI.
    pub tool: String,
    /// Absolute path to the executable, or `null` to return to the ladder.
    #[serde(default)]
    pub path: Option<String>,
}

/// `toolchain_prepare`: install one managed version.
///
/// `url` and `digest` are required in practice: a managed install fails closed
/// without a published digest (`checksum_mismatch`), because an unverifiable
/// archive must never be unpacked.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolchainPrepareRequest {
    /// `adb` or `frida`.
    pub tool: String,
    /// Version to pin; the extracted tool must report exactly this.
    #[serde(default)]
    pub version: Option<String>,
    /// Archive to fetch. `None` is a request the caller cannot verify.
    #[serde(default)]
    pub url: Option<String>,
    /// Published SHA-256 of the archive.
    #[serde(default)]
    pub digest: Option<String>,
}

/// `server_ensure`: the one ABI this device needs.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerEnsureRequest {
    /// Device ABI, either spelling: `arm64-v8a` or `android-arm64`.
    pub abi: String,
    /// Frida version to match; `null` uses the resolved desktop CLI's version.
    #[serde(default)]
    pub version: Option<String>,
    /// Published SHA-256 of the `.xz` asset.
    #[serde(default)]
    pub digest: Option<String>,
    /// Explicit asset URL; `null` derives it from the configured mirror.
    #[serde(default)]
    pub url: Option<String>,
}

/// `server_status`: read one device's server state, or one remote endpoint's.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerStatusRequest {
    /// Device serial; required unless a remote endpoint is resolved.
    #[serde(default)]
    pub serial: String,
    /// Remote path to inspect; `null` uses the default.
    #[serde(default)]
    pub remote_path: Option<String>,
    /// Remote `frida-server` endpoint (`host:port`); overrides the saved one.
    #[serde(default)]
    pub remote_host: Option<String>,
    /// Bearer token that endpoint requires. A secret: never logged, never echoed.
    #[serde(default)]
    pub token: Option<String>,
}

/// `server_start`: push (when needed), verify, and launch.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerStartRequest {
    /// Device serial.
    pub serial: String,
    /// Verified local artifact to push; `null` uses the binary on the device.
    #[serde(default)]
    pub local_path: Option<String>,
    /// Remote path; `null` uses the default.
    #[serde(default)]
    pub remote_path: Option<String>,
    /// Restart a server that already runs the expected version.
    #[serde(default)]
    pub force_restart: bool,
}

/// `server_stop`: kill every `frida-server` on one device.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerStopRequest {
    /// Device serial.
    pub serial: String,
}

/// `device_apps`: the installed-package list.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceAppsRequest {
    /// Device serial; required unless a remote or Gadget endpoint is resolved.
    #[serde(default)]
    pub serial: String,
    /// Remote `frida-server` or gadget endpoint (`host:port`); overrides the saved one.
    #[serde(default)]
    pub remote_host: Option<String>,
    /// Bearer token that endpoint requires. A secret: never logged, never echoed.
    #[serde(default)]
    pub token: Option<String>,
    /// Include packages that ship with the system image.
    #[serde(default)]
    pub include_system: bool,
}

/// `device_processes`: the running-process list.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceProcessesRequest {
    /// Device serial; required unless a remote endpoint is resolved.
    #[serde(default)]
    pub serial: String,
    /// Remote `frida-server` endpoint (`host:port`); overrides the saved one.
    #[serde(default)]
    pub remote_host: Option<String>,
    /// Bearer token that endpoint requires. A secret: never logged, never echoed.
    #[serde(default)]
    pub token: Option<String>,
}

/// `session_start`: everything one injection needs.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionStartRequest {
    /// Device serial; required unless a remote endpoint is resolved.
    ///
    /// A remote session has no USB serial: the engine files it under
    /// `remote:<host>`, so a blank value is not an unnamed device.
    #[serde(default)]
    pub serial: String,
    /// Remote `frida-server` endpoint (`host:port`); overrides the saved one.
    #[serde(default)]
    pub remote_host: Option<String>,
    /// Bearer token that endpoint requires. A secret: never logged, never echoed.
    #[serde(default)]
    pub token: Option<String>,
    /// Target a `frida-gadget` endpoint, even when the saved mode is USB.
    #[serde(default)]
    pub is_gadget: bool,
    /// Attach or spawn.
    pub mode: InjectMode,
    /// What `target` names.
    pub target_kind: TargetKind,
    /// Pid, package, or process name.
    pub target: String,
    /// Script name for the tab; blank uses `custom-script`.
    #[serde(default)]
    pub script_name: String,
    /// Script source, including any `@frida-gui` metadata block.
    pub script_source: String,
    /// Values for the metadata block's parameters.
    #[serde(default)]
    pub values: ParamValues,
    /// Workbook script the session came from; blank behaves as absent.
    #[serde(default)]
    pub script_id: Option<String>,
    /// Extra Frida CLI flags, appended verbatim.
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// Environment overrides, applied on top of the UTF-8 variables.
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
}

impl SessionStartRequest {
    /// Validates the boundary rules and converts onto the engine's request.
    ///
    /// `connection` is what the command resolved against the saved settings, so
    /// a remote mode saved by the user needs no serial in the payload.
    ///
    /// # Errors
    ///
    /// [`crate::error::ErrorCode::ParamsInvalid`] for a blank target or script
    /// source, and for a blank serial on a request that is neither remote nor a
    /// Gadget: the engine cannot explain a request that named no device.
    pub fn into_request(self, connection: ResolvedConnection) -> Result<StartRequest, AppError> {
        let serial = self.serial.trim().to_owned();
        // An explicit `isGadget` wins over the saved mode: the request is how a
        // caller addresses one gadget without changing the user's setting.
        let is_gadget = self.is_gadget || connection.is_gadget();
        if serial.is_empty() && !connection.is_remote() && !is_gadget {
            return Err(super::invalid("serial"));
        }

        // A gadget is reached over TCP even when nothing is saved, so an
        // explicit request without a host still has an endpoint.
        let remote_host = connection
            .remote_host
            .or_else(|| is_gadget.then(|| DEFAULT_GADGET_HOST.to_owned()));

        // A gadget exposes exactly one process, named `Gadget`; a blank target
        // there is the default rather than a boundary failure.
        let (target_kind, target) = match super::required(&self.target, "target") {
            Ok(target) => (self.target_kind, target.to_owned()),
            Err(_) if is_gadget => (TargetKind::Name, DEFAULT_GADGET_TARGET.to_owned()),
            Err(error) => return Err(error),
        };
        super::required(&self.script_source, "scriptSource")?;

        Ok(StartRequest {
            serial,
            is_gadget,
            remote_host,
            token: connection.token,
            mode: self.mode,
            target_kind,
            target,
            script_name: self.script_name,
            script_source: self.script_source,
            values: self.values,
            // The three additive fields the engine already accepts. A blank
            // script id is the same as none: it is a display key, and `""`
            // would show up as an unnamed script rather than as "not from a
            // workbook script".
            script_id: non_empty(self.script_id),
            extra_args: self.extra_args,
            env: self.env,
            // The command attaches both when the saved logging mode asks for a
            // file; the engine resolves the file name it belongs to from here.
            log_file: None,
            max_log_file_bytes: crate::core::frida::DEFAULT_MAX_LOG_FILE_BYTES,
        })
    }
}

/// `session_stop`: one session by id.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionIdRequest {
    /// Stable session identity.
    pub session_id: String,
}

/// `session_logs`: retained output, optionally from a sequence onwards.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLogsRequest {
    /// Stable session identity.
    pub session_id: String,
    /// Return only lines with a greater per-session sequence.
    #[serde(default)]
    pub after_seq: Option<u64>,
}

/// `session_restart`: re-run one session, optionally with changed inputs.
///
/// Every override is optional, so `{ sessionId }` still means exactly what it
/// always meant: re-run the original request verbatim.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRestartRequest {
    /// Stable session identity.
    pub session_id: String,
    /// Replacement script source; its `@frida-gui` block is re-read from it.
    #[serde(default)]
    pub script_source: Option<String>,
    /// Replacement script name for the tab.
    #[serde(default)]
    pub script_name: Option<String>,
    /// Replacement parameter values; `null` keeps the original ones.
    #[serde(default)]
    pub values: Option<ParamValues>,
    /// Replacement extra Frida CLI flags.
    #[serde(default)]
    pub extra_args: Option<Vec<String>>,
}

/// `session_call_rpc`: one `rpc.exports` method and its arguments.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionCallRpcRequest {
    /// Stable session identity.
    pub session_id: String,
    /// Export name, exactly as the script declares it.
    pub method: String,
    /// Positional arguments the export receives.
    #[serde(default)]
    pub args: Vec<Value>,
    /// How long to wait for the answer, clamped to `500..=60000`.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// `session_eval`: JavaScript evaluated in the live script's own realm.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionEvalRequest {
    /// Stable session identity.
    pub session_id: String,
    /// The expression or statements to evaluate.
    pub code: String,
    /// How long to wait for the answer, clamped to `500..=60000`.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// `session_rpc_exports`: list the exports the live script declares.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionRpcExportsRequest {
    /// Stable session identity.
    pub session_id: String,
    /// How long to wait for the answer, clamped to `500..=30000`.
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// `session_export_logs`: where one session's complete output is written.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionExportLogsRequest {
    /// Stable session identity.
    pub session_id: String,
    /// Target file; blank or absent picks a file in the configured log directory.
    #[serde(default)]
    pub destination: Option<String>,
}

/// The attach target, as the UI submits it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetRequest {
    /// `pid`, `package`, or `name`.
    pub kind: String,
    /// The value `kind` interprets.
    pub value: String,
}

/// `preflight_run`: the seven checks, against one device and target.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightRequest {
    /// Device serial; required unless a remote endpoint is resolved.
    #[serde(default)]
    pub serial: String,
    /// Remote `frida-server` endpoint (`host:port`); overrides the saved one.
    #[serde(default)]
    pub remote_host: Option<String>,
    /// Bearer token that endpoint requires. A secret: never logged, never echoed.
    #[serde(default)]
    pub token: Option<String>,
    /// `attach` or `spawn`; `null` behaves as `attach`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Target to verify, when one is already chosen.
    #[serde(default)]
    pub target: Option<TargetRequest>,
    /// Remote server path to inspect.
    #[serde(default)]
    pub server_path: Option<String>,
    /// Digest the cached artifact must carry.
    #[serde(default)]
    pub server_digest: Option<String>,
    /// Target a `frida-gadget` endpoint, even when the saved mode is USB.
    #[serde(default)]
    pub is_gadget: bool,
    /// OS family of the device, when the caller already knows it.
    #[serde(default)]
    pub platform: Option<DevicePlatform>,
}

impl PreflightRequest {
    /// Converts onto the engine's context, validating the target kind.
    ///
    /// `connection` is what the command resolved against the saved settings; a
    /// remote run has no device serial to name.
    ///
    /// # Errors
    ///
    /// [`crate::error::ErrorCode::ParamsInvalid`] for a blank serial on a request
    /// that is neither remote nor a Gadget, or a target kind the engine does not
    /// define.
    pub fn into_context(
        self,
        connection: ResolvedConnection,
    ) -> Result<PreflightContext, AppError> {
        let serial = self.serial.trim().to_owned();
        let is_gadget = self.is_gadget || connection.is_gadget();
        if serial.is_empty() && !connection.is_remote() && !is_gadget {
            return Err(super::invalid("serial"));
        }

        let mut context = PreflightContext::new(serial).with_mode(match self.mode.as_deref() {
            Some(mode) => InjectionMode::parse(mode),
            None => InjectionMode::Attach,
        });
        if is_gadget {
            context = context.with_gadget(true);
        }
        if let Some(host) = connection
            .remote_host
            .or_else(|| is_gadget.then(|| DEFAULT_GADGET_HOST.to_owned()))
        {
            context = context.with_remote_host(host);
        }
        if let Some(platform) = self.platform {
            context = context.with_platform(platform);
        }
        if let Some(token) = connection.token {
            context = context.with_token(token);
        }

        if let Some(target) = self.target {
            let value = super::required(&target.value, "target.value")?;
            let kind = match target.kind.trim().to_ascii_lowercase().as_str() {
                "pid" => PreflightTargetKind::Pid,
                "package" => PreflightTargetKind::Package,
                "name" => PreflightTargetKind::Name,
                other => {
                    return Err(crate::error::AppError::new(
                        crate::error::ErrorCode::ParamsInvalid,
                        format!("Unknown target kind: {other}"),
                    ))
                }
            };
            context = context.with_target(Target::new(kind, value));
        }
        if let Some(path) = non_empty(self.server_path) {
            context = context.with_server_path(path);
        }
        if let Some(digest) = non_empty(self.server_digest) {
            context = context.with_server_digest(digest);
        }

        Ok(context)
    }
}

/// `preflight_repair`: one failed check, and the context it failed in.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightRepairRequest {
    /// Stable check id, e.g. `server-binary`.
    pub check_id: String,
    /// The same context the run was given.
    pub context: PreflightRequest,
}

/// `script_parse`: extract the declared parameter schema.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptParseRequest {
    /// Script source, including any `@frida-gui` metadata block.
    pub source: String,
}

/// `script_local_delete`, `script_local_record_run`, `profile_get`,
/// `profile_delete`, `profile_mark_run`: one stored record by id.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordIdRequest {
    /// Stable identifier of the stored record.
    pub id: String,
}

/// `script_import`: the file the user picked.
///
/// The file dialog belongs to the frontend; the command validates and reads the
/// path it was given, so no dialog plugin crosses this seam.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptImportRequest {
    /// Absolute path of a `.js` file the user chose.
    pub path: String,
}

/// `codeshare_search`: browse or search the public repository.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeshareSearchRequest {
    /// Query text; empty browses the front page.
    #[serde(default)]
    pub query: String,
    /// One-based page number.
    #[serde(default = "first_page")]
    pub page: u32,
}

fn first_page() -> u32 {
    1
}

/// `codeshare_project`: one project by reference.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeshareProjectRequest {
    /// `author/project`, with or without decoration.
    pub reference: String,
}

/// `codeshare_trust`: record a reviewed fingerprint.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeshareTrustRequest {
    /// `author/project`.
    pub reference: String,
    /// SHA-256 of the source the user reviewed.
    pub fingerprint: String,
}

/// `diagnostics_classify`: one line to match against the rule table.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClassifyRequest {
    /// Producer, e.g. `frida` or `adb`.
    #[serde(default)]
    pub source: String,
    /// The line itself; already on the user's screen when they ask.
    pub message: String,
}

/// The device facts a bundle may carry, as the UI submits them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceReportRequest {
    /// The selected serial; registered as a secret before export.
    #[serde(default)]
    pub serial: String,
    /// `ro.build.version.release`.
    #[serde(default)]
    pub android_release: Option<String>,
    /// `ro.build.version.sdk`.
    #[serde(default)]
    pub sdk: Option<String>,
    /// `ro.product.cpu.abi`.
    #[serde(default)]
    pub abi: Option<String>,
    /// `getenforce`.
    #[serde(default)]
    pub selinux: Option<String>,
    /// Server lifecycle state.
    #[serde(default)]
    pub server_state: Option<String>,
    /// The version the device reports.
    #[serde(default)]
    pub server_version: Option<String>,
    /// The version the desktop CLI reports.
    #[serde(default)]
    pub cli_version: Option<String>,
    /// Whether the two versions agree.
    #[serde(default)]
    pub version_match: Option<bool>,
}

impl DeviceReportRequest {
    fn into_report(self) -> DeviceReport {
        DeviceReport {
            serial: self.serial,
            android_release: self.android_release,
            sdk: self.sdk,
            abi: self.abi,
            selinux: self.selinux,
            server_state: self.server_state,
            server_version: self.server_version,
            cli_version: self.cli_version,
            version_match: self.version_match,
        }
    }
}

/// `diagnostics_bundle`: what to collect, and where to write it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BundleCommandRequest {
    /// Destination archive; a missing `.zip` suffix is appended.
    pub destination: String,
    /// Device snapshot, when a device was selected.
    #[serde(default)]
    pub device: Option<DeviceReportRequest>,
    /// Device-side `frida-server` tail, collected by the caller.
    #[serde(default)]
    pub server_log: String,
    /// Filtered logcat extract, collected by the caller.
    #[serde(default)]
    pub logcat: String,
}

impl BundleCommandRequest {
    /// Converts onto the writer's request, with this build's version.
    ///
    /// # Errors
    ///
    /// [`crate::error::ErrorCode::ParamsInvalid`] when the destination is blank.
    pub fn into_request(self) -> Result<crate::core::diagnostics::BundleRequest, AppError> {
        let destination = super::required(&self.destination, "destination")?;

        let mut request = crate::core::diagnostics::BundleRequest::new(
            PathBuf::from(destination),
            env!("CARGO_PKG_VERSION"),
        );
        request.device = self.device.map(DeviceReportRequest::into_report);
        request.server_log = self.server_log;
        request.logcat = self.logcat;

        Ok(request)
    }
}

/// `log_list`: retained application log lines.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogListRequest {
    /// Return only lines with a greater sequence.
    #[serde(default)]
    pub after_seq: Option<u64>,
}

/// `diagnostics_run_operation`: one allowlisted palette operation.
///
/// `id` stays a string at the boundary and is parsed against the eighteen-id
/// allowlist in [`crate::core::operations`], so an unknown id is a typed
/// `params_invalid` failure naming the ids that work rather than a serde error
/// that names none of them.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationRequest {
    /// One of the eighteen canonical kebab-case ids.
    pub id: String,
    /// Device serial; required by every operation that touches a device.
    #[serde(default)]
    pub serial: Option<String>,
}

/// `app_open_url`: one of the two addresses the product may open.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenUrlRequest {
    /// Absolute URL; validated against the updater's allowlist before it opens.
    pub url: String,
}

/// `mcp_start`: the fields a start may override before it binds.
///
/// Every field is optional and every one of them is persisted first when it is
/// supplied: a panel that starts the listener on a new port is also a panel that
/// wants the next launch to use that port, so the request is the save payload.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct McpStartRequest {
    /// Loopback port; `None` keeps the stored one.
    pub port: Option<u16>,
    /// Whether requests must carry the bearer token.
    pub require_auth: Option<bool>,
    /// Whether the server starts automatically when the application opens.
    pub enabled: Option<bool>,
}

impl McpStartRequest {
    /// The fields the request actually overrides, if any.
    ///
    /// A start with no request, or with every field absent, is a pure start: it
    /// must not write `settings.json`, because nothing was asked to change.
    pub fn persists_settings(&self) -> bool {
        self.port.is_some() || self.require_auth.is_some() || self.enabled.is_some()
    }
}

/// The response of `script_import`.
///
/// The core value is internal to the store, so it gets a serialisable twin rather
/// than a `Serialize` derive it does not need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedScriptDto {
    /// File name the source came from.
    pub name: String,
    /// Decoded UTF-8 source.
    pub source: String,
    /// Size of the decoded source in bytes.
    pub size_bytes: usize,
    /// Origin marker stored with the script.
    pub origin: String,
}

impl From<ImportedScript> for ImportedScriptDto {
    fn from(script: ImportedScript) -> Self {
        Self {
            name: script.name,
            source: script.source,
            size_bytes: script.size_bytes,
            origin: script.origin,
        }
    }
}

/// `script_local_save`: the editable half of a stored script.
///
/// Re-exported rather than redefined: the field list lives with the store that
/// validates it, and a second declaration would drift.
pub type ScriptSaveCommand = ScriptSaveRequest;

fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use serde_json::{json, Value};

    fn decode<T: serde::de::DeserializeOwned>(raw: Value) -> T {
        serde_json::from_value(raw).expect("the request decodes")
    }

    #[test]
    fn requests_accept_camel_case_and_default_their_optionals() {
        let request: SessionStartRequest = decode(json!({
            "serial": "R58M1234AB",
            "mode": "attach",
            "targetKind": "package",
            "target": "com.example.app",
            "scriptSource": "Java.perform(function () {});",
        }));

        assert_eq!(request.mode, InjectMode::Attach);
        assert_eq!(request.target_kind, TargetKind::Package);
        assert!(request.script_name.is_empty());
        assert!(request.values.is_empty());
        assert!(request.script_id.is_none());
        assert!(request.extra_args.is_empty());
        assert!(request.env.is_empty());

        let saved: ScriptSaveCommand = decode(json!({"name": "hook", "source": "x"}));
        assert_eq!(saved.name, "hook");
        assert!(saved.tags.is_empty());
    }

    #[test]
    fn a_device_apps_request_defaults_to_third_party_only() {
        let request: DeviceAppsRequest = decode(json!({"serial": "R58M1234AB"}));

        assert!(!request.include_system);
        assert!(request.remote_host.is_none());
        assert!(request.token.is_none());
    }

    #[test]
    fn a_device_apps_request_can_name_a_remote_or_gadget_endpoint_instead_of_a_serial() {
        let remote: DeviceAppsRequest = decode(json!({
            "remoteHost": "127.0.0.1:7891",
            "token": "s3cret",
            "includeSystem": true,
        }));

        assert!(remote.serial.is_empty());
        assert_eq!(remote.remote_host.as_deref(), Some("127.0.0.1:7891"));
        assert_eq!(remote.token.as_deref(), Some("s3cret"));
        assert!(remote.include_system);

        let gadget: DeviceAppsRequest = decode(json!({"remoteHost": "127.0.0.1:27042"}));
        assert!(gadget.serial.is_empty());
        assert_eq!(gadget.remote_host.as_deref(), Some("127.0.0.1:27042"));
    }

    #[test]
    fn a_session_request_validates_its_boundary_fields() {
        let blank = SessionStartRequest {
            serial: "  ".to_owned(),
            remote_host: None,
            token: None,
            is_gadget: false,
            mode: InjectMode::Attach,
            target_kind: TargetKind::Name,
            target: "demo".to_owned(),
            script_name: String::new(),
            script_source: "x".to_owned(),
            values: ParamValues::new(),
            script_id: None,
            extra_args: Vec::new(),
            env: std::collections::BTreeMap::new(),
        };
        assert_eq!(
            blank
                .into_request(ResolvedConnection::usb())
                .expect_err("blank serial")
                .code,
            ErrorCode::ParamsInvalid
        );

        let request = SessionStartRequest {
            serial: "R58M1234AB".to_owned(),
            remote_host: None,
            token: None,
            is_gadget: false,
            mode: InjectMode::Spawn,
            target_kind: TargetKind::Package,
            target: "com.example.app".to_owned(),
            script_name: "  ".to_owned(),
            script_source: "Java.perform(function () {});".to_owned(),
            values: ParamValues::from([("pkg".to_owned(), json!("com.example.app"))]),
            script_id: Some("  ".to_owned()),
            extra_args: Vec::new(),
            env: std::collections::BTreeMap::new(),
        }
        .into_request(ResolvedConnection::usb())
        .expect("a complete request converts");

        assert_eq!(request.mode, InjectMode::Spawn);
        assert_eq!(request.target_kind, TargetKind::Package);
        assert_eq!(request.values.len(), 1);
        assert!(request.script_id.is_none(), "a blank id is no id");
    }

    #[test]
    fn a_gadget_session_request_needs_no_serial_and_defaults_its_target() {
        let request = decode::<SessionStartRequest>(json!({
            "isGadget": true,
            "mode": "attach",
            "targetKind": "name",
            "target": "  ",
            "scriptSource": "console.log('hi');",
        }))
        .into_request(ResolvedConnection::usb())
        .expect("a gadget names itself, not a device");

        assert!(
            request.serial.is_empty(),
            "the engine files it under the host"
        );
        assert!(request.is_gadget);
        assert_eq!(request.remote_host.as_deref(), Some(DEFAULT_GADGET_HOST));
        assert_eq!(request.target, DEFAULT_GADGET_TARGET);
        assert_eq!(request.target_kind, TargetKind::Name);

        // The saved mode alone is enough: the request need not repeat it.
        let saved = decode::<SessionStartRequest>(json!({
            "mode": "attach",
            "targetKind": "pid",
            "target": "4242",
            "scriptSource": "console.log('hi');",
        }))
        .into_request(ResolvedConnection {
            remote_host: Some(DEFAULT_GADGET_HOST.to_owned()),
            token: None,
            is_gadget: true,
        })
        .expect("a saved gadget mode needs no serial either");

        assert!(saved.is_gadget);
        assert_eq!(saved.target, "4242");
        assert_eq!(saved.target_kind, TargetKind::Pid);
    }

    #[test]
    fn a_remote_session_request_needs_no_serial_but_an_endpoint_does() {
        let remote = decode::<SessionStartRequest>(json!({
            "remoteHost": "127.0.0.1:7891",
            "token": "s3cret",
            "mode": "attach",
            "targetKind": "name",
            "target": "demo",
            "scriptSource": "console.log('hi');",
        }));

        let request = remote
            .into_request(ResolvedConnection {
                remote_host: Some("127.0.0.1:7891".to_owned()),
                token: Some("s3cret".to_owned()),
                is_gadget: false,
            })
            .expect("a remote session names no serial");

        assert!(request.serial.is_empty());
        assert_eq!(request.remote_host.as_deref(), Some("127.0.0.1:7891"));
        assert_eq!(request.token.as_deref(), Some("s3cret"));

        // The same payload without a resolved endpoint is a deviceless request.
        let error = decode::<SessionStartRequest>(json!({
            "mode": "attach",
            "targetKind": "name",
            "target": "demo",
            "scriptSource": "console.log('hi');",
        }))
        .into_request(ResolvedConnection::usb())
        .expect_err("no serial and no endpoint");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    #[test]
    fn a_session_request_carries_its_additive_fields() {
        let request: SessionStartRequest = decode(json!({
            "serial": "R58M1234AB",
            "mode": "spawn",
            "targetKind": "package",
            "target": "com.example.app",
            "scriptSource": "Java.perform(function () {});",
            "scriptId": " hook-1 ",
            "extraArgs": ["--runtime=v8", "--no-pause"],
            "env": {"FG_TRACE": "1", "PYTHONUTF8": "1"},
        }));

        assert_eq!(request.script_id.as_deref(), Some(" hook-1 "));
        assert_eq!(request.extra_args, ["--runtime=v8", "--no-pause"]);
        assert_eq!(request.env.len(), 2);

        let forwarded = request
            .into_request(ResolvedConnection::usb())
            .expect("a complete request converts");

        assert_eq!(forwarded.script_id.as_deref(), Some("hook-1"));
        assert_eq!(forwarded.extra_args.len(), 2);
        assert_eq!(forwarded.env.get("FG_TRACE").map(String::as_str), Some("1"));
    }

    #[test]
    fn a_preflight_request_converts_and_refuses_an_unknown_target_kind() {
        let context: PreflightContext = decode::<PreflightRequest>(json!({
            "serial": "R58M1234AB",
            "mode": "spawn",
            "target": {"kind": "package", "value": "com.example.app"},
            "serverPath": "/data/local/tmp/frida-server",
        }))
        .into_context(ResolvedConnection::usb())
        .expect("a complete context converts");

        assert_eq!(context.serial, "R58M1234AB");
        assert_eq!(context.mode, InjectionMode::Spawn);
        assert_eq!(
            context.target.as_ref().map(|target| target.value.as_str()),
            Some("com.example.app")
        );
        assert_eq!(
            context.server_path.as_deref(),
            Some("/data/local/tmp/frida-server")
        );

        let error = decode::<PreflightRequest>(json!({
            "serial": "R58M1234AB",
            "target": {"kind": "thread", "value": "main"},
        }))
        .into_context(ResolvedConnection::usb())
        .expect_err("an unknown kind is a boundary failure");
        assert_eq!(error.code, ErrorCode::ParamsInvalid);
    }

    #[test]
    fn a_remote_preflight_request_carries_its_endpoint_and_token() {
        let context: PreflightContext = decode::<PreflightRequest>(json!({
            "remoteHost": "127.0.0.1:7891",
            "token": "s3cret",
        }))
        .into_context(ResolvedConnection {
            remote_host: Some("127.0.0.1:7891".to_owned()),
            token: Some("s3cret".to_owned()),
            is_gadget: false,
        })
        .expect("a remote context names no serial");

        assert!(context.serial.is_empty());
        assert_eq!(context.remote_host.as_deref(), Some("127.0.0.1:7891"));
        assert_eq!(context.token.as_deref(), Some("s3cret"));
    }

    #[test]
    fn a_gadget_or_ios_preflight_request_converts_without_a_serial() {
        let gadget: PreflightContext = decode::<PreflightRequest>(json!({
            "isGadget": true,
            "mode": "attach",
        }))
        .into_context(ResolvedConnection::usb())
        .expect("a gadget names its host, not a device");

        assert!(gadget.is_gadget);
        assert!(gadget.serial.is_empty());
        assert_eq!(gadget.remote_host.as_deref(), Some(DEFAULT_GADGET_HOST));
        assert_eq!(gadget.platform, None);

        let ios: PreflightContext = decode::<PreflightRequest>(json!({
            "serial": "00008030-001A2D3E0AF8802E",
            "platform": "ios",
        }))
        .into_context(ResolvedConnection::usb())
        .expect("a USB iPhone is a device, just not an adb one");

        assert_eq!(ios.platform, Some(DevicePlatform::Ios));
        assert!(!ios.is_gadget);
        assert_eq!(ios.serial, "00008030-001A2D3E0AF8802E");
    }

    #[test]
    fn an_open_url_request_decodes_its_single_camel_case_field() {
        let request: OpenUrlRequest = decode(json!({"url": "https://linux.do"}));

        assert_eq!(request.url, "https://linux.do");
    }

    #[test]
    fn a_bundle_request_reports_this_build_and_carries_the_device_snapshot() {
        let request: crate::core::diagnostics::BundleRequest =
            decode::<BundleCommandRequest>(json!({
                "destination": "/tmp/bundle",
                "device": {"serial": "R58M1234AB", "abi": "arm64-v8a", "versionMatch": true},
                "serverLog": "tail",
            }))
            .into_request()
            .expect("a destination is enough");

        assert_eq!(request.app_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(request.server_log, "tail");
        assert!(request.logcat.is_empty());
        let device = request.device.expect("the snapshot is carried");
        assert_eq!(device.abi.as_deref(), Some("arm64-v8a"));
        assert_eq!(device.version_match, Some(true));
    }

    #[test]
    fn an_imported_script_serialises_in_camel_case() {
        let dto = ImportedScriptDto::from(ImportedScript {
            name: "hook.js".to_owned(),
            source: "Java.perform(function () {});".to_owned(),
            size_bytes: 28,
            origin: "imported".to_owned(),
        });

        let encoded = serde_json::to_value(&dto).expect("the DTO serialises");
        assert_eq!(encoded["sizeBytes"], json!(28));
        assert_eq!(encoded["origin"], json!("imported"));
    }

    #[test]
    fn an_mcp_start_request_keeps_every_field_optional() {
        let empty: McpStartRequest = decode(json!({}));
        assert!(!empty.persists_settings());
        assert_eq!(empty.port, None);

        let partial: McpStartRequest = decode(json!({"requireAuth": false}));
        assert!(partial.persists_settings());
        assert_eq!(partial.require_auth, Some(false));
        assert_eq!(partial.port, None);
        assert_eq!(partial.enabled, None);
    }

    #[test]
    fn a_codeshare_search_defaults_to_the_first_page() {
        let request: CodeshareSearchRequest = decode(json!({}));

        assert_eq!(request.page, 1);
        assert!(request.query.is_empty());
    }
}
