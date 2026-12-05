//! Fixtures shared by the command-group suites.
//!
//! A command takes `tauri::State<'_, AppState>`, so a test needs a real Tauri app
//! holding the state — that is what proves the registration and the state
//! injection work, not just the body. The app never shows a window: the mock
//! runtime builds the same managed-state container without a webview.

use std::future::Future;

use serde::de::DeserializeOwned;
use serde_json::Value;
use tauri::ipc::{CallbackFn, InvokeBody};
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime};
use tauri::webview::InvokeRequest;
use tauri::Manager;

use crate::state::test_support::Fakes;
use crate::state::AppState;

/// A mock-runtime app plus the fakes the state was built from.
pub(crate) struct Harness {
    app: tauri::App<MockRuntime>,
    /// The isolated platform, shared with the state.
    pub(crate) platform: std::sync::Arc<crate::platform::fake::FakePlatform>,
    /// The offline artifact-download transport, shared with the state.
    pub(crate) http: std::sync::Arc<crate::core::toolchain::FakeHttpTransport>,
    /// The offline CodeShare transport, shared with the state.
    pub(crate) share: std::sync::Arc<crate::core::codeshare::FakeHttpTransport>,
    /// The scripted `adb` executor, shared with the state.
    pub(crate) executor: std::sync::Arc<crate::core::adb::test_support::FakeExecutor>,
    /// Everything the sink was asked to emit.
    pub(crate) emitted: std::sync::Arc<crate::events::RecordingEventSink>,
    /// The updater's offline transport, so a check or an install is scriptable.
    pub(crate) updater_transport: std::sync::Arc<crate::core::updater::FakeUpdateTransport>,
}

impl Harness {
    /// Builds a harness whose `adb` and `frida` resolve from an isolated `PATH`.
    pub(crate) fn new() -> Self {
        Self::build(crate::state::test_support::fakes())
    }

    /// Builds a harness whose `frida` is `stub`, for a test that runs a session.
    pub(crate) fn with_frida_stub(stub: &str) -> Self {
        Self::build(crate::state::test_support::fakes_with_frida_stub(stub))
    }

    fn build(fakes: Fakes) -> Self {
        let Fakes {
            state,
            platform,
            http,
            share,
            executor,
            emitted,
            updater_transport,
        } = fakes;

        let app = mock_builder()
            .invoke_handler(crate::invoke_handler())
            .manage(state)
            .build(mock_context(noop_assets()))
            .expect("the mock app builds");

        Self {
            app,
            platform,
            http,
            share,
            executor,
            emitted,
            updater_transport,
        }
    }

    /// The managed state, as a command receives it.
    pub(crate) fn state(&self) -> tauri::State<'_, AppState> {
        self.app.state::<AppState>()
    }

    /// Opens a webview so a command can be dispatched over the real IPC seam.
    ///
    /// This is what proves the wire contract rather than the body: the command
    /// name, the `{ request }` argument key, and the camelCase field names are all
    /// resolved by Tauri and serde, exactly as the webview triggers them.
    pub(crate) fn dispatch(&self) -> Dispatcher {
        let webview =
            tauri::WebviewWindowBuilder::new(&self.app, "main", tauri::WebviewUrl::default())
                .build()
                .expect("the mock webview builds");

        Dispatcher { webview }
    }
}

/// One webview that commands are invoked through.
pub(crate) struct Dispatcher {
    webview: tauri::WebviewWindow<MockRuntime>,
}

impl Dispatcher {
    /// Invokes `command` with `{ request }` and returns the decoded payload.
    pub(crate) fn invoke<T: DeserializeOwned>(&self, command: &str, request: Value) -> T {
        match self.invoke_raw(command, request) {
            Ok(response) => response.deserialize::<T>().unwrap_or_else(|error| {
                panic!("{command} returned a payload that does not match its DTO: {error}")
            }),
            Err(error) => panic!("{command} failed: {error}"),
        }
    }

    /// Invokes `command` and returns the error envelope it reported.
    pub(crate) fn invoke_error(&self, command: &str, request: Value) -> Value {
        match self.invoke_raw(command, request) {
            Ok(response) => panic!("{command} was expected to fail, got {response:?}"),
            Err(error) => error,
        }
    }

    fn invoke_raw(
        &self,
        command: &str,
        request: Value,
    ) -> Result<tauri::ipc::InvokeResponseBody, Value> {
        get_ipc_response(
            &self.webview,
            InvokeRequest {
                cmd: command.to_owned(),
                callback: CallbackFn(0),
                error: CallbackFn(1),
                url: "http://tauri.localhost"
                    .parse()
                    .expect("the invoke URL parses"),
                body: InvokeBody::Json(serde_json::json!({ "request": request })),
                headers: Default::default(),
                invoke_key: tauri::test::INVOKE_KEY.to_string(),
            },
        )
    }
}

/// Decodes a camelCase JSON payload into its request DTO, as the wire does.
///
/// A group that builds its request as a Rust struct proves the command body but
/// skips the serde layer; going through JSON is what catches a renamed or
/// misspelled field on the request side.
pub(crate) fn decode<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value)
        .unwrap_or_else(|error| panic!("the request payload decodes: {error}"))
}

/// Runs one command future to completion on the runtime Tauri commands use.
pub(crate) fn run<F: Future>(future: F) -> F::Output {
    tauri::async_runtime::block_on(future)
}

/// The sorted field names of a serialised payload.
pub(crate) fn wire_keys(value: &Value) -> Vec<String> {
    let Value::Object(fields) = value else {
        panic!("expected a JSON object, got {value}");
    };
    let mut keys: Vec<String> = fields.keys().cloned().collect();
    keys.sort_unstable();

    keys
}

/// Asserts a camelCase field name and returns its value.
pub(crate) fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    value
        .get(name)
        .unwrap_or_else(|| panic!("missing field {name} in {value}"))
}
