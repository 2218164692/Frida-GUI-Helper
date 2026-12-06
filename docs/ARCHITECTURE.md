# Frida GUI Helper 2.0 — Architecture

Target release: **2.0.0**. Supersedes the v1.0.9 Wails + Go + Vue architecture.
Status: accepted; M0–M4 are complete and `v2.0.0` is ready to tag.
Vocabulary is defined in [GLOSSARY.md](GLOSSARY.md);
entry wording rules in [GLOSSARY-FORMAT.md](GLOSSARY-FORMAT.md).

This document is the contract for the Rust core, the IPC boundary, and the
workbench UI. If an implementation disagrees with it, either the code or this
document is wrong — decide which before merging.

---

## 1. Design vocabulary

The architecture is described with **deep modules**: a large amount of behaviour
behind a small interface, sitting at a clean seam.

| Term               | Meaning here                                                                                                                                               |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Module**         | Anything with an interface and an implementation. A Rust module, a trait plus its adapters, a Vue component, a store, or a tier-spanning slice.            |
| **Interface**      | Everything a caller must know: signatures, invariants, ordering, error modes, configuration, performance bounds. Not just the type signature.              |
| **Implementation** | The code behind the interface. Internal helpers are not part of the interface, even when they are separately tested.                                       |
| **Depth**          | Leverage per unit of interface. `Frida::start` is deep: one call hides process launch, stream pumping, buffering, and exit classification.                 |
| **Seam**           | The place where behaviour can be swapped without editing the caller. The platform trait and the tool-source resolution are seams; the IPC boundary is one. |
| **Adapter**        | A concrete implementation of a seam: `WindowsPlatform`, `UnixPlatform`, `SystemToolSource`, `ManagedToolSource`.                                           |
| **Leverage**       | What callers gain. Every command and every test crosses the same small surfaces.                                                                           |
| **Locality**       | What maintainers gain. A Windows console-window fix happens once, in the platform adapter, not in twenty call sites.                                       |

**One adapter means a hypothetical seam; two adapters mean a real one.** This
repository has two real seams: the platform (Windows, Unix) and the tool source
(system, managed). The IPC boundary has one adapter (Tauri), and storage has one
backend (files), so neither gets a trait: both are tested through their concrete
interface. Script provenance varies by composition — hub, local, imported,
CodeShare — rather than by a trait with four adapters.

---

## 2. System shape

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Vue 3 workbench — views, stores, domain helpers                              │
│   Sidebar · WorkbenchHeader · CodeMirrorEditor · TerminalDrawer              │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                │ lib/tauri-api.ts  (the only @tauri-apps/api import)
┌───────────────────────────────▼──────────────────────────────────────────────┐
│ IPC seam — typed commands (Result<T, AppError>) + 4 events                   │
├──────────────────────────────────────────────────────────────────────────────┤
│ commands/  (thin adapters: DTO mapping, validation, event emission)          │
├──────────────────────────────────────────────────────────────────────────────┤
│ Deep modules                                                                │
│  toolchain · adb · frida · preflight · script_params · diagnostics           │
│  storage · codeshare · script_hub                                            │
├──────────────────────────────────────────────────────────────────────────────┤
│ platform seam — WindowsPlatform / UnixPlatform                               │
└───────────────────────────────┬──────────────────────────────────────────────┘
                                │ child processes, files, AppCache
                     adb · frida CLI · single-ABI frida-server
```

Dependency rule: **arrows point down only**. `commands` may call any core module;
core modules never call `commands`; no core module imports Tauri except through
`platform` (paths) and the event emitter injected by `commands`. The frontend
never talks to a process or a file directly.

---

## 3. Current layout

This is the tree after M3, not a target sketch. The `src-tauri/` modules and the
`frontend/` regions below are present in the repository; the Go/Wails tree is
not.

```
src-tauri/
  Cargo.toml
  tauri.conf.json
  src/
    main.rs                 # binary shell
    lib.rs                  # Tauri builder, state, capability wiring
    error.rs                # AppError + ErrorCode + RecoveryAction
    events.rs               # event names, envelopes, emit helpers
    state.rs                # AppState: Arc<...> handles for core modules
    bridge.rs               # Tauri event sink, app:log -> LogBuffer route, shutdown hook
    platform/
      mod.rs                # Platform trait (the platform seam) + shared path scan
      windows.rs            # CREATE_NO_WINDOW, taskkill /T /F, .exe suffix
      unix.rs               # process groups, kill(-pgid), 0o600, exec bit
      fake.rs               # test adapter: isolated dirs, env, PATH
    core/
      toolchain.rs          # resolution precedence + version probes
      toolchain/            # internals: transport, archive, server cache, managed
      adb.rs                # devices, apps, processes, shell, push, forward
      frida.rs              # session lifecycle, bounded streams, temp scripts
      preflight.rs          # 7 checks + repairs
      script_params.rs      # @frida-gui schema parse + safe JS rendering
      diagnostics.rs        # classifier, log ring, redacted bundle
      operations.rs         # 18 allowlisted palette operations (M2)
      storage.rs            # profiles, settings, local scripts, trust store
      codeshare.rs          # search, fetch, review, fingerprint trust
      script_hub.rs         # embedded, versioned script catalog
      mcp.rs                # loopback JSON-RPC endpoint for outside agents
      mcp/                  # internals: http transport, protocol, tools, resources
    commands/
      mod.rs                # invoke_handler registration
      health.rs             # M0 tracer bullet: get_app_info
      dto.rs                # request/response types (camelCase over the wire)
      device.rs  session.rs  script.rs  profile.rs  preflight.rs
      settings.rs  toolchain.rs  codeshare.rs  diagnostics.rs
frontend/
  index.html
  package.json
  vite.config.ts
  tsconfig.json
  src/
    main.ts
    App.vue                 # 3-region shell only (budget: ≤120 lines)
    styles/tokens.css       # the only file with colour values
    styles/base.css         # Tailwind v4 entry + base typography
    ipc/types.ts            # DTO mirrors of commands/*.rs
    ipc/client.ts           # typed command client (Tauri IPC or preview mock)
    lib/tauri-api.ts        # the only @tauri-apps/api import
    lib/errors.ts           # AppError guards + recovery dispatch
    stores/                 # module-scoped reactive stores
    domain/                 # pure: palette catalog, script catalog, log filter, follow-tail, finding, param form, mcp client config
    components/
      layout/  device/  editor/  params/  terminal/
      command-palette/  preflight/  profiles/  scripts/  codeshare/  settings/  ui/
```

**Current tree (M3 complete).** `src-tauri/` holds the Rust core and the 45
command adapters; `frontend/` holds the Vue workbench; `docs/` holds the
contract. Product metadata: [`VERSION`](../VERSION) and
[`FRIDA_VERSION`](../FRIDA_VERSION). Gates and tooling:
[`tools/check-version.ps1`](../tools/check-version.ps1) and
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

The v1.0.9 Go/Wails tree (`app.go`, `app_*.go`, `internal/`, `cmd/`, `build/`,
`main.go`, `go.mod`, `go.sum`, `wails.json`) was deleted in M3 after the parity
sign-off. It is unreachable from `main`; the `v1.0.9` tag remains the historical
record.

### Legacy → 2.0 map

The 2.0 modules are ports, not rewrites from memory. Every v1.0.9 behaviour has a
named source. The left-hand paths are **historical**: read them at tag `v1.0.9`,
not in the working tree.

| v1.0.9 source (tag `v1.0.9`)                                                                                                            | 2.0 owner                        | Change                                                     |
| --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------- | ---------------------------------------------------------- |
| `internal/toolchain/toolchain.go`                                                                                                       | `platform` + `core/toolchain`    | App-dir-first becomes system-first; managed dir is opt-in. |
| `internal/runtime/manager.go`                                                                                                           | `core/toolchain` server cache    | Four ABI servers become one on-demand ABI.                 |
| `internal/adb/adb.go`                                                                                                                   | `core/adb.rs`                    | Same operations, structured errors, no UI strings.         |
| `internal/frida/frida.go`                                                                                                               | `core/frida.rs`                  | Keep bounded readers; sessions gain typed state.           |
| `app_preflight.go`                                                                                                                      | `core/preflight.rs`              | Seven checks extracted out of `App`.                       |
| `internal/scriptparams/scriptparams.go`                                                                                                 | `core/script_params.rs`          | Unchanged `@frida-gui` contract, no `eval`.                |
| `internal/diagnostics/classifier.go`, `redact.go`                                                                                       | `core/diagnostics.rs`            | Same rules, added bundle and log ring.                     |
| `internal/logstream/logstream.go`                                                                                                       | `core/diagnostics` ring          | Becomes the `app:log` producer.                            |
| `internal/profiles/store.go`, `internal/settings/store.go`, `internal/scriptstore/store.go`                                             | `core/storage.rs`                | One atomic-write primitive for all stores.                 |
| `internal/codeshare/client.go`                                                                                                          | `core/codeshare.rs`              | Review-before-run and fingerprint trust preserved.         |
| `internal/scripts/scripts.go`                                                                                                           | `core/script_hub.rs`             | Catalog becomes data, aligned to Frida 16/17.              |
| `internal/processutil/process_windows.go`                                                                                               | `platform/windows.rs`            | Trait-isolated; Unix adapter added.                        |
| `app.go`                                                                                                                                | `commands/*`                     | Split per domain; zero business logic.                     |
| `internal/operations/operations.go`                                                                                                     | `commands` + palette catalog     | Same 18 actions, now discoverable via `Ctrl+K`.            |
| `internal/updater/checker.go`                                                                                                           | `core/toolchain` + Tauri updater | Version checks split by owned component.                   |

---

## 4. Rust deep-module map

All fourteen modules live under `src-tauri/src/`. Each entry states the **external
interface**, what the **implementation** hides, the invariant that must never
leak, and the milestone that lands it.

### 4.1 `platform` — the OS seam (M1)

```rust
pub trait Platform: Send + Sync {
    fn cache_dir(&self) -> Result<PathBuf, AppError>;
    fn config_dir(&self) -> Result<PathBuf, AppError>;
    fn temp_dir(&self) -> Result<PathBuf, AppError>;
    fn home_dir(&self) -> Result<PathBuf, AppError>;
    fn env_var(&self, key: &str) -> Option<String>;
    fn find_on_path(&self, exe: &str) -> Option<PathBuf>;
    fn candidate_names(&self, exe: &str) -> Vec<String>; // `adb.exe`, `adb`
    fn find_in(&self, directories: &[PathBuf], exe: &str) -> Option<PathBuf>;
    fn is_executable(&self, path: &Path) -> bool;
    fn environment_bin_dirs(&self) -> &'static [&'static str]; // Scripts, bin, …
    fn command(&self, program: &Path) -> Command;        // never shows a console
    fn terminate_tree(&self, child: &mut Child) -> Result<(), AppError>;
    fn reveal(&self, path: &Path) -> Result<(), AppError>;
    fn open_url(&self, url: &str) -> Result<(), AppError>;  // default browser, no shell
    fn launch_installer(&self, path: &Path) -> Result<(), AppError>; // Windows only
    fn set_private_file_permissions(&self, path: &Path) -> Result<(), AppError>;
    fn make_executable(&self, path: &Path) -> Result<(), AppError>;
}
```

`native()` returns the adapter for the host, so callers never choose one.
`cache_dir` and `config_dir` are app-scoped (`…/frida-gui-helper`), `home_dir` is
the plain user home because `~` display and redaction need that prefix, and no
directory is created by the seam: storage decides when to write.

- **Implementation hides:** Win32 `CREATE_NO_WINDOW` plus `taskkill /T /F`; Unix
  process groups and `kill(-pgid)`; per-OS executable suffixes, with `.exe`
  preferred over an extensionless shim standing beside it (conda, venv, MSYS2),
  and the Unix executable bit; the interpreter-environment directory order
  (`Scripts` / `Library/bin` / `bin`); `0o600` for materialised scripts and
  execute bits for a freshly extracted artifact; file-manager invocation. Termination is idempotent: an already-reaped child is never
  signalled, so a recycled pid cannot be hit.
- **Invariant:** no `cfg!(windows)` outside `platform/`. Callers never build a
  process, kill a tree, or loosen a permission directly, so a child process can
  never flash a console window and never outlive its session.
- **Depth:** one trait, two adapters, every child process and every path in the
  application.
- **Tests:** adapter unit tests for path candidates, real-process termination
  (parent and grandchild), and file modes; every other module's suite runs
  against `platform/fake.rs`, whose directories, environment, and PATH are
  isolated per test, which never mutates the process environment, and which
  delegates spawning and termination to the host adapter so a test process is
  created and stopped by exactly the code a product process is.

### 4.2 `toolchain` — resolution and version truth (M1)

```rust
pub struct Toolchain { /* resolver state, probe cache, transport, event sink */ }

impl Toolchain {
    pub fn resolve(&self, tool: Tool) -> Result<ToolBinding, AppError>;
    pub fn state(&self, tool: Tool) -> ToolState;       // binding | error + probes
    pub fn snapshot(&self) -> ToolchainSnapshot;
    pub fn set_override(&self, tool: Tool, path: Option<PathBuf>);
    pub fn configure(&self, config: ToolchainConfig);
    pub fn invalidate(&self);
    pub fn prepare(&self, request: &PrepareRequest) -> Result<PreparedTool, AppError>;
    pub fn server(&self) -> ServerCache;
}

pub struct ToolBinding {
    pub tool: Tool,               // Adb | Frida | FridaPs
    pub path: PathBuf,
    pub version: Version,         // as the tool printed it, compared numerically
    pub source: ToolSource,       // Custom | Path | Venv | Conda | Pipx | Managed
}

pub struct ToolState {
    pub tool: Tool,
    pub binding: Option<ToolBinding>,
    pub error: Option<AppError>,
    pub attempts: Vec<ProbeAttempt>,   // every candidate probed, in ladder order
}
```

- **Implementation hides:** the precedence ladder (§5.1), candidate generation,
  version probes with deadlines, probe caching, the "explicit override must not
  silently fall through" rule, the opt-in managed install with its safe archive
  extraction, and the single-ABI server cache (§5.3).
- **Invariant:** every returned binding has a probed version. A path without a
  working version probe is not a binding — it is an attempt, and attempts are
  reported, so a surprising resolution is explainable before a run. A custom
  override that is missing, not executable, or does not answer its probe is a
  hard `toolchain_probe_failed` with a `reset_override` recovery, never a
  fall-through to `PATH`.
- **Seams:** `Platform` for paths, environment, and the probe child process;
  `HttpTransport` for artifact bytes (`ReqwestTransport` over rustls in the
  product, `FakeHttpTransport` in tests, so no test touches the network); and
  `EventSink` for `runtime:progress`. A production resolver owns its client, so
  `configure` rebuilds it — a changed proxy URL takes effect without a restart,
  and an unusable one is refused with the previous configuration intact. An
  injected transport is authoritative and is never replaced.
- **Depth:** callers receive path + version + provenance; the ladder, mirror
  policy, digest verification, and install state stay inside. Resolution is
  cached until `set_override`, `prepare`, or `configure` changes the inputs.

### 4.3 `adb` — device transport (M1)

```rust
impl Adb {
    pub async fn devices(&self) -> Result<Vec<Device>, AppError>;
    pub async fn apps(&self, serial: &str, include_system: bool) -> Result<Vec<AppEntry>, AppError>;
    pub async fn processes(&self, serial: &str) -> Result<Vec<ProcessInfo>, AppError>;
    pub async fn shell(&self, serial: &str, argv: &[&str]) -> Result<ShellOutput, AppError>;
    pub async fn push(&self, serial: &str, local: &Path, remote: &str) -> Result<String, AppError>;
    pub async fn forward(&self, serial: &str, local: u16, remote: u16) -> Result<(), AppError>;
    // probes: probe_root, probe_abi, getprop, selinux_mode, package_installed,
    //         logcat_tail, read_server_log
    // lifecycle: server_status, server_start, server_stop, server_pid,
    //            find_server_binary, find_matching_server_binary
    // evidence:  collect_crash_evidence, inspect_apk_protections
}

pub struct CrashEvidence { pub serial: String, pub package: Option<String>,
                           pub collected_at: String, pub crash_logcat: Vec<String>,
                           pub runtime_logcat: Vec<String>, pub dropbox: Vec<String>,
                           pub app_crash_logs: Vec<AppCrashFile>, pub summary: String }
pub struct AppCrashFile { pub path: String, pub lines: Vec<String> }

pub struct ApkProtectionReport { pub serial: String, pub package: String,
                                 pub apk_paths: Vec<String>,
                                 pub protections: Vec<DetectedProtection>,
                                 pub safe_to_hook_app_classes: bool, pub summary: String }
pub struct DetectedProtection { pub vendor: String, pub category: String,
                                pub indicators: Vec<String>, pub risk_level: String,
                                pub hook_advice: String }
```

- **Implementation hides:** `adb devices -l` and `ps` parsing, multi-device
  selection, authorization states, retries with deadlines, `su` identity
  probing, `getprop` reads, remote path validation and discovery, the push
  target resolution, and silent subprocesses. Running a command crosses an
  internal `CommandExecutor` seam, so every parse, retry, fallback chain, and
  server workflow is tested offline.
- **Invariant:** a serial is always explicit; no command may implicitly target
  "the only connected device". A remote path is an allowlist (letters, digits,
  `/`, `.`, `_`, `-`), so it can never become a device command.
- **Depth:** the UI asks for devices/apps/processes; parsing quirks and OEM
  differences stay here. `push` returns the path it actually wrote, because a
  directory target appends a file name.
- **Discovery is one rule, applied everywhere.** `find_server_binary` resolves a
  candidate to the first executable it holds — the path itself, then
  `frida-server`, `frida-server-bin`, then any `frida-server-*` sibling — and
  every caller (pre-flight, operations, `server_start`) goes through it, so a
  phone that keeps `/data/local/tmp/frida-server-16` beside the default starts
  the same binary the checks inspected. `find_matching_server_binary` adds the
  version constraint without touching the device: it walks the same candidates
  plus each sibling in the same directory and answers only when `--version`
  matches the desktop CLI.
- **Crash evidence is best-effort and never interpolated.**
  `collect_crash_evidence` reads four independent sources — `logcat -b crash`
  (80 lines), the `AndroidRuntime`/`DEBUG`/`libc` buffer (120), the system
  dropbox report (60) and the app's own crash files — and a source the device
  denies is empty rather than fatal, because losing the two sources it *could*
  read would lose the diagnosis. A package name that is not a dotted identifier
  never reaches a device path, so it cannot name `..` or a second command.
- **Protection inspection is advisory, not a gate.**
  `inspect_apk_protections` runs read-only `pm path` / `unzip -l` / `ls`,
  matches the entry list against the curated packer table, and reports
  `safe_to_hook_app_classes: false` for a packer or dex-protector. A device that
  refuses a listing produces a clean report; the only error is a package name
  that is not a package name.

### 4.4 `frida` — session engine (M1)

```rust
impl Frida {
    pub async fn start(&self, req: StartRequest) -> Result<SessionInfo, AppError>;
    pub async fn stop(&self, id: &SessionId) -> Result<SessionInfo, AppError>;
    pub async fn restart(&self, id: &SessionId) -> Result<SessionInfo, AppError>;
    pub async fn restart_with_overrides(&self, id: &SessionId, o: RestartOverrides)
        -> Result<SessionInfo, AppError>;
    pub async fn wait_ready(&self, id: &SessionId, timeout: Duration)
        -> Result<SessionInfo, AppError>;
    pub async fn call_rpc(&self, id: &SessionId, method: &str, args: Vec<Value>,
                          timeout: Duration) -> Result<Value, AppError>;
    pub async fn eval_in_session(&self, id: &SessionId, code: &str, timeout: Duration)
        -> Result<Value, AppError>;
    pub async fn list_rpc_exports(&self, id: &SessionId, timeout: Duration)
        -> Result<Vec<String>, AppError>;
    pub fn list(&self) -> Vec<SessionInfo>;
    pub fn get(&self, id: &SessionId) -> Option<SessionInfo>;
    pub fn active_for_target(&self, serial: &str, target: &str, pid: Option<u32>)
        -> Vec<SessionInfo>;
    pub fn attach_crash_evidence(&self, id: &SessionId, evidence: Value);
    pub fn logs(&self, id: &SessionId, after_seq: Option<u64>) -> Result<Vec<SessionLogEntry>, AppError>;
    pub fn export_logs(&self, id: &SessionId, destination: &Path)
        -> Result<LogExportOutcome, AppError>;
    pub fn clear_history(&self) -> usize;
    pub async fn stop_all_and_wait(&self, timeout: Duration) -> usize;
}

pub struct RestartOverrides { pub script_source: Option<String>,
                              pub script_name: Option<String>,
                              pub script_id: Option<String>,
                              pub values: Option<ParamValues>, pub merge_values: bool,
                              pub extra_args: Option<Vec<String>>,
                              pub env: Option<BTreeMap<String, String>> }

pub struct StartRequest {
    pub serial: String,                 // never empty, never implicit
    pub mode: InjectMode,               // Attach | Spawn
    pub target_kind: TargetKind,        // Pid | Name | Package
    pub target: String,
    pub script_name: String,            // `custom-script` when blank
    pub script_source: String,          // rendered, then written to disk
    pub values: ParamValues,            // @frida-gui values
    pub script_id: Option<String>,      // workbook script, a display key only
    pub extra_args: Vec<String>,        // a CLI-only flag forces CLI mode
    pub env: BTreeMap<String, String>,  // applied over the UTF-8 defaults
    pub log_file: Option<PathBuf>,      // a `.log` file, or the directory it goes in
    pub max_log_file_bytes: u64,        // 50 MiB until the settings say otherwise
}

pub struct SessionInfo {
    pub session_id: SessionId,          // a newtype; serialises as a string
    pub serial: String, pub mode: InjectMode, pub target_kind: TargetKind,
    pub target: String, pub script_name: String,
    pub state: SessionState,            // starting | running | stopping | exited | failed
    pub started_at: String, pub ended_at: Option<String>, pub duration_ms: u64,
    pub exit_reason: Option<ExitReason>, // stopped | cancelled | completed | failed
    pub exit_code: Option<i32>, pub error: Option<String>,
    pub pid: Option<u32>,               // learned from the runner's ready frame
    pub script_id: Option<String>, pub values: ParamValues,
    pub last_event_at: Option<String>,  // silence, not death
    pub runner: Option<String>,         // `bridge` | `cli`
    pub crash_evidence: Option<Value>,  // collected, or attached by a caller
    pub log_count: usize,
    pub log_file_path: Option<String>,  // the complete output, when one is written
}

pub struct SessionLogEntry {
    pub session_id: SessionId, pub sequence: u64, pub timestamp: String,
    pub stream: LogStream, pub level: LogLevel, pub message: String,
    pub event_type: Option<String>,     // log | send | error | meta | detached
    pub payload: Option<Value>,         // the structured send() payload
    pub data_base64: Option<String>,    // the binary argument, bounded
    pub meta: bool,                     // runner chrome, not script output
    pub line_number: Option<u32>,       // the throw a bridge `error` frame named
}

pub struct LogExportOutcome { pub path: String, pub lines: usize, pub bytes: u64 }
```

- **Implementation hides:** `@frida-gui` rendering before the write, temp script
  materialisation (`<temp>/frida-gui-helper/process-<pid>/hook-<id>.js`, owner
  only, pruned after seven days), `-D`/`-f`/`-p`/`-N`/`-n`/`-l` argument
  construction, bounded line readers, per-session history rings, exit-code and
  exit-reason classification, duration, reinjection, and process-tree
  termination.
- **Invariant:** a physical output line is always drained but never retained
  whole — a 2 MiB line without a newline becomes at most 16 KiB plus a visible
  `… [output truncated]` marker and the following lines still arrive. History is
  bounded to 2,000 lines and 4 MiB per session. The retained ring and the
  `session:log` events share one sequence assigned under one lock. One session's
  output never appears under another id.
- **Invariant:** the stopping transition and the terminal transition are one
  atomic step each on the session's lifecycle lock, so a `stop` that races a
  natural exit either wins (the exit is reported `stopped`) or finds a terminal
  session and publishes nothing — a finished session is never moved back to
  `stopping`, and no `stopping` event can follow the final one.
- **Invariant:** stopping a session is idempotent, terminates its whole tree,
  waits for the stream drain, records `exitReason`/`exitCode`/`durationMs`,
  deletes the temp script and its empty process directory, prunes completed
  history beyond 50 entries, and only then publishes the final `session:updated`.
  `restart` makes one bounded wait and refuses to spawn a second CLI when that
  wait expires. `stop_all_and_wait` deletes leftovers even when its deadline
  passes, but reports only sessions that are still unconfirmed as `cancelled`: a
  session that already exited keeps its own verdict.
- **Depth:** five calls replace the entire lifecycle; the registry, buffers,
  scripts, and cleanup are invisible. The only seams are `Platform` (process,
  paths, permissions) and `CliResolver` (the toolchain in the product, a stub CLI
  in tests) plus `EventSink`.
- **UTF-8 is injected, not assumed.** Every child gets `PYTHONIOENCODING=utf-8`
  and `PYTHONUTF8=1` before the caller's own `env` is layered on top, because
  Python on Windows defaults its streams to the console code page and a script
  that logs Chinese text dies with `UnicodeEncodeError` *inside* the transport
  thread — which Frida reports as a dead session. The caller may override either
  variable deliberately; it can never lose them silently. Both runners get them,
  because the plain CLI is a Python program too.
- **Two runners, one engine.** `Launch` picks per request. The embedded Python
  bridge (`frida/bridge.py`, `include_str!`-ed by `frida/bridge.rs`) is preferred
  because it is the only runner that can report a pid, a structured `send()`
  payload, or an RPC result: it speaks line-oriented frames prefixed
  `__FG_EVENT__:` and never draws a banner. It is refused — never half-used —
  when the CLI has no owning interpreter (discovery reads the shebang, the CLI's
  own directory, and the parent of `Scripts`/`bin`; it never asks `PATH`), when a
  lazy, cached `python -c "import frida"` probe fails, or when the caller passed
  a flag only the CLI understands (`args::bridge_runtime`). The plain CLI is the
  fallback: its banner, prompt, and Python `repr()` payloads are recognised by
  `bridge::is_cli_banner_line` and retained as `meta` lines, so the terminal
  still shows them while `lastEventAt` counts only real output.
- **Asynchrony is explicit.** `start` returning `running` and the script having
  *attached* are different questions: `wait_ready` is what answers the second, and
  conflating them shows the user a lie during a slow attach.
- **One live script, addressed three ways.** `call_rpc` invokes an export the
  script declares through `rpc.exports`, `eval_in_session` evaluates JavaScript in
  the same realm, and `list_rpc_exports` enumerates the exports with the runner's
  internal helpers removed. All three are bridge-only: on a CLI session they
  refuse with an error that says so rather than pretending there is no export.
  `restart_with_overrides` re-runs the original immutable request with a new
  script, values (replaced or merged), flags, or environment.
- **A log file is written beside the ring, never from it.** `StartRequest.log_file`
  names the file, or the directory the session's own `<target>_<stamp>_<id>.log`
  is created in (`session_log_filename` keeps `[A-Za-z0-9._-]` of the target, so a
  target can never steer the write out of that directory). Every retained line —
  `meta` chrome included — is appended as
  `[<timestamp>] [<level>] [<stream>] <message>` through a `BufWriter` flushed per
  line, so a tail sees it live, and the writer stops at `max_log_file_bytes` with
  exactly one `[log file cap reached]` footer. Reaching the cap is a warning, never
  a failed session: a disk filling up must not take an injection down.
  `export_logs` copies that complete file — streamed in fixed chunks, owner-only,
  renamed into place — so a long run's output survives the 2,000-line / 4 MiB
  ring, and falls back to the retained ring when no file was written. A relative
  `-o` / `--output` target in `extra_args` is resolved into the configured log
  directory before the CLI sees it, because the shell's working directory is not
  a choice the user made.
- **Two target facts the registry can answer.** `active_for_target` reports every
  live session on a serial/target pair, consulting the pid when one is known
  because it is the strongest identity — two process names can collide and a
  package can be renamed between runs. `attach_crash_evidence` records evidence
  a caller collected, best-effort: an unknown id is a no-op, since losing evidence
  about a session that already ended is the worse outcome.

- **Remote sessions are the same engine.** `StartRequest.remote_host` (plus an
  optional `token`) switches the transport flag from `-D <serial>` to
  `-H <host>`, adds `--token` before the caller's extra flags, and reaches the
  bridge as `remoteHost`/`token` in its owner-only config, where it becomes
  `frida.get_device_manager().add_remote_device(host, token=…)`. A remote request
  with no serial is filed under `remote:<host>`, so the registry, the tab, and the
  log key stay non-empty instead of failing `device_not_found`. The token is never
  part of a `SessionInfo`, an event, or a log line. Hosts are validated before any
  process exists: whitespace, control characters, and every one of `;`, `&`, `|`,
  `$`, backtick, both quotes, and both angle brackets are refused.

### 4.5 `preflight` — preconditions (M1)

```rust
impl Preflight {
    /// A report is the answer, not an error path: failures come back as checks.
    pub async fn run(&self, ctx: &PreflightContext) -> PreflightReport;
    pub async fn repair(&self, check: CheckId, ctx: &PreflightContext) -> Result<PreflightReport, AppError>;
}

pub struct PreflightReport {
    pub ready: bool, pub device_serial: String, pub abi: Option<String>,
    pub cli_version: Option<String>, pub server_version: Option<String>,
    pub server_path: Option<String>, pub target_available: bool,
    pub checked_at: String, pub checks: Vec<PreflightCheck>,
    pub warnings: Vec<PreflightWarning>,        // cannot fail the gate
    pub protections: Vec<DetectedProtection>,   // packers the target ships
}

pub struct PreflightWarning { pub id: String, pub severity: String,
                              pub message: String, pub suggestion: String }
```

- **Implementation hides:** the seven checks (device/ADB authorization, root,
  ABI, desktop CLI, matching server artifact, server state/version, target
  presence), their order and short-circuiting, version compatibility, and which
  repair belongs to which failure.
- **Invariant:** every failing check carries a non-empty repair action; a
  preflight never mutates the device except through `repair`. All seven checks
  are always present, in `CheckId::ALL` order: a short-circuited check is
  reported as not checked, never omitted.
- **The seven checks are unchanged; the report grew two advisory fields.**
  `warnings` and `protections` answer what will *surprise* a run, never whether it
  may start, so nothing in them can flip `ready`. Three sources, three
  identifiers: `host-encoding` (`info` — no UTF-8 `PYTHONIOENCODING` or
  `PYTHONUTF8` on this host, so a hand-run `frida` may fail on non-ASCII output);
  `target-version-drift` (`info` — the CLI and the server match each other but not
  the default download target, which only decides what a *future* install fetches);
  and `packer-antidebug` (`warn` — the target APK ships a packer or anti-analysis
  product, with that product's `hook_advice` as the suggestion).
  The protection probe runs only for a package target with a valid package name,
  and only when the device check passed: a phone that is not reachable cannot be
  introspected. `protections` carries the same detections in structured form so
  the UI can list vendors and risk levels instead of re-parsing the sentence.
- **Remote mode keeps the same seven rows.** When `PreflightContext.remote_host`
  is set there is no `adb` channel: `device` validates the endpoint, `root` and
  `abi` state why they do not apply, `server-binary` says the remote host owns the
  binary, `server` probes `frida-ps -H <host> [--token …]` through
  `Adb::remote_server_status`, and `target` matches the process list that same
  call returns. A malformed endpoint fails `device` and short-circuits the rest,
  exactly as a missing USB device does, and the whole run never sends an `adb`
  command.
- **Depth:** one report drives the header badge, the dialog, the optional
  automatic pre-injection check, and the pre-flight advisory list.

### 4.6 `script_params` — declarative inputs (M1)

```rust
pub fn parse(source: &str) -> Result<Option<ParameterSchema>, AppError>;
pub fn prepare(source: &str, values: &ParamValues) -> Result<RenderedScript, AppError>;
pub fn render(source: &str, values: &ParamValues) -> Result<String, AppError>;

pub type ParamValues = BTreeMap<String, serde_json::Value>;

pub type ParameterSchema = Metadata;
pub type RenderedScript = PreparedScript;

pub struct Metadata {
    pub name: String,
    pub description: String,
    pub parameters: Vec<Parameter>,
}

pub struct Parameter {
    pub name: String,
    pub label: String,
    pub description: String,
    pub placeholder: String,
    pub kind: ParameterType,            // string | number | boolean | select
    pub required: bool,
    pub default: Option<serde_json::Value>, // Some(false), Some(0), Some("") are defaults
    pub options: Vec<String>,
}

pub struct PreparedScript {
    pub source: String,                 // executable source
    pub metadata: Option<Metadata>,     // None for a legacy script
}
```

`parse` returns `Ok(None)` for a script without a `@frida-gui` block, which is
what keeps v1.0.9 scripts working: `prepare` and `render` then return the source
byte for byte, values included. `prepare` parses and renders in one pass, so the
runner asks for the form and the executable source together; `render` is the
render-only convenience over the same code path.

- **Implementation hides:** comment-block scanning, JSON extraction, type
  normalisation (`string`, `number`, `boolean`, `select`), default and required
  validation, and JavaScript-literal encoding.
- **Invariant:** values are rendered as JS literals, never concatenated; nothing
  is evaluated. Unresolved placeholders are a validation error, not a runtime
  surprise, and a value that is not a finite number is refused rather than
  rendered.
- **Errors:** `script_invalid` for the pragma itself, an undeclared placeholder,
  or a schema the renderer cannot honour; `params_invalid` for supplied values
  that do not satisfy the schema.
- **Depth:** the editor parses on idle, the form renders from schema, the runner
  renders once. No caller knows the pragma syntax.

### 4.7 `diagnostics` — evidence and recovery (M1)

```rust
pub fn classify(source: &str, message: &str) -> Option<DiagnosticFinding>;
pub fn redact<S: AsRef<str>>(text: &str, secrets: &[S]) -> Redaction; // { text, redactions }

impl Diagnostics {
    pub fn new(platform: Arc<dyn Platform>, sink: Arc<dyn EventSink>) -> Self;
    pub fn logs(&self) -> &LogBuffer;
    pub fn register_secret(&self, secret: impl Into<String>);
    pub fn scrub(&self, text: &str) -> String;
    pub fn bundle(&self, req: BundleRequest) -> Result<BundleOutcome, AppError>;
}

impl LogBuffer {
    pub fn push(&self, level: LogLevel, source: &str, message: &str) -> LogEntry;
    pub fn entries(&self, after: Option<u64>) -> Vec<LogEntry>;
    pub fn clear(&self);
}

pub struct DiagnosticFinding {
    pub code: DiagnosticCode,   // spawn-timeout | gadget-required | early-end-of-stream
                                // permission-denied | version-mismatch
                                // attach-target-missing | device-unavailable
                                // port-busy | script-error
    pub title: String,
    pub reason: String,
    pub action: String,
    pub recovery: RecoveryAction,   // the same button shape §6.3 defines
    pub recoverable: bool,
}

pub struct LogEntry { pub seq: u64, pub timestamp: String, pub level: LogLevel,
                      pub source: String, pub message: String,
                      pub finding: Option<DiagnosticFinding> }

pub struct BundleRequest { pub destination: PathBuf, pub app_version: String,
                           pub device: Option<DeviceReport>, pub server_log: String,
                           pub logcat: String, pub secrets: Vec<String> }
pub struct BundleOutcome { pub path: PathBuf, pub size_bytes: u64, pub redactions: u64 }
```

- **Bundle contents.** Exactly five entries, each redacted then capped:
  `report.json`, `logs.txt`, `frida-server.log`, `logcat-frida.txt`, `README.txt`.
  `report.json` carries version, generation time, platform, the device snapshot,
  and the list of what the archive therefore omits. The request has no field for
  an environment block and none for a script source, so neither can be packaged.
- **Caps.** 1 MiB per entry, 8 MiB per archive, 2 000 lines / 1 MiB in the log
  ring. A `destination` without a `.zip` suffix gains one; the archive is written
  through a temp file in the destination directory and renamed.
- **Labels.** `<DEVICE_SERIAL>`, `<TEMP>`, `<LOCAL_PATH>`, `<USER>`, `<TOKEN>`.
  Registered secrets are matched literally in both slash spellings; home and temp
  prefixes and credentials are matched by pattern, so an unregistered host path is
  still scrubbed. A quoted credential keeps both quotes (`api_key: "<TOKEN>"`),
  the length floor is measured on the value rather than the quotes, and a value
  that is already one of these labels is left alone, so redaction is idempotent.
  `Redaction::redactions` counts every replacement, and
  `BundleOutcome::redactions` is the sum across the archive's entries.
- **Implementation hides:** the rule table (spawn timeout, gadget required,
  early end-of-stream, permission denied, version mismatch, attach target missing,
  device unavailable, a busy port, and a runtime script error), redaction of
  serials, usernames, home paths and tokens, bundle size caps, and the bounded
  application log.
- **Invariant:** anything crossing the IPC boundary or leaving in a bundle is
  already redacted; a bundle never contains a raw environment block.
- **Depth:** every error path gains a cause and a recovery action without local
  matching logic.

### 4.8 `storage` — durable local state (M1)

```rust
impl Storage {
    pub fn profiles(&self) -> &ProfileStore;
    pub fn settings(&self) -> &SettingsStore;
    pub fn scripts(&self) -> &LocalScriptStore;
    pub fn trust(&self) -> &TrustStore;
}
```

- **Implementation hides:** one atomic-write primitive (temp file, flush, rename,
  backup), cross-process locking, schema versioning and migration, corruption
  recovery, per-store size limits, and default locations from `Platform`.
- **Invariant:** a crash mid-write leaves either the old file or the new file,
  never a truncated one. A `.previous` copy is decoded before it is promoted, and
  an unreadable copy — primary or staged — is quarantined as
  `<name>.corrupt-<utc-timestamp>` and reported as `storage_corrupt`; the
  `detail` field names that quarantine file and never its directory, so an
  exported bundle cannot leak a home path. A mutation is written from a staged
  copy and adopted in memory only after the write succeeds.
- **Depth:** stores expose list/get/save/delete; durability is not a caller
  concern.
- **`Settings.logging` decides whether output also goes to disk.** `mode` is
  `off` (the default), `app_dir` (`<config>/logs`), or `custom_dir`; `customDir`
  is trimmed and stripped of control characters, and `maxFileMb` is clamped to
  `1..=500` (default 50). The block carries serde defaults, so a settings file
  written before it existed loads as `off` rather than as corruption.
  `Profile.extraArgs` is the same kind of addition: trimmed, blank entries
  dropped, bounded to 64 flags of at most 512 characters each, and absent from an
  older `profiles.json` it simply defaults to no flags.
- **`Settings.connection` is the remote transport.** `mode` is `usb` or `remote`,
  with `remoteHost` and a bearer `token`. All three carry serde defaults, so a
  settings file written before this field existed loads as USB with empty strings;
  `remoteHost` and `token` are trimmed and stripped of control characters on every
  read and save, and the token is registered as a diagnostic secret.

### 4.9 `codeshare` — third-party scripts (M1)

```rust
impl CodeShare {
    pub fn new(transport: Arc<dyn HttpTransport>, trust: Arc<TrustStore>,
               cache_dir: impl Into<PathBuf>) -> Self;
    pub fn at(base_url: &str, ...) -> Self;      // a mirror, and every test
    pub async fn search(&self, query: &str, page: u32) -> Result<SearchResult, AppError>;
    pub async fn project(&self, reference: &str) -> Result<SharedProject, AppError>;
    pub fn trust(&self, reference: &str, fingerprint: &str) -> Result<TrustState, AppError>;
}

pub struct SearchResult { pub items: Vec<ProjectSummary>, pub query: String, pub page: u32,
                          pub total_pages: u32, pub source: ResultSource, // online | cache
                          pub cached_at: Option<String>, pub warning: Option<String> }

pub struct SharedProject { pub reference: String, pub id: String, pub name: String,
                           pub description: String, pub owner: String, pub slug: String,
                           pub frida_version: String, pub likes: u32, pub source: String,
                           pub fingerprint: String, pub trust_state: TrustState,
                           pub url: String, pub origin: ResultSource,
                           pub cached_at: Option<String>, pub warning: Option<String> }
```

- **Caps and deadlines.** 120-character query, page 1–500, 2 MiB list response,
  2 MiB source (2.5 MiB project envelope), 15 s whole-request deadline, and at
  most five same-origin redirects.
- **Origin, not host.** A redirect must keep the exact origin — scheme, lowercased
  host, and effective port — so an `https` request can never be answered over
  `http`, or by another service on the same host. The transport refuses it in the
  redirect policy and the client re-checks the final URL; a base URL without a
  pinnable origin refuses every response. Reaching the redirect cap on the
  configured origin is reported as `too_many_redirects`, not as a foreign origin,
  because the two need different advice.
- **Cache.** `AppCache/codeshare/search-<hash>.json` and
  `project-<hash>.json`, written atomically. A transport, HTTP, layout, or payload
  failure falls back to that copy with `warning` set and `cached_at` filled; with
  no cache it is `codeshare_unreachable`, never an empty list.
- **Validation.** A reference must be `author/slug` (an `@` prefix and trailing
  slash are normalised away); a payload whose `owner/slug` differs from the
  requested one is refused and never cached.
- **Trust.** `trust` accepts a 64-hex SHA-256 and records it through
  `storage::TrustStore`. `project` returns `new`, `trusted`, or `changed`, and a
  `changed` source carries a warning that the diff must be re-reviewed before a
  run.
- **Implementation hides:** HTTP with connect/read deadlines, redirect policy,
  response size caps, a tolerant tag scanner for the server-rendered pages (an
  HTML5 tree builder and a selector engine would cost megabytes for four element
  names), on-disk response cache, and fingerprint comparison against the reviewed
  source.
- **Invariant:** a project's source is fetched for review before any run; a
  changed fingerprint invalidates trust.
- **Depth:** three calls cover browse → review → trust; transport and cache
  failures become typed, explainable errors.

### 4.10 `script_hub` — curated catalog (M3)

```rust
impl ScriptHub {
    pub fn list() -> Vec<ScriptTemplate>;   // catalog order, always
    pub fn get(id: &str) -> Option<ScriptTemplate>;
}

/// The static verdict for one script, whichever way it arrived.
pub fn analyze_script_safety(source: &str) -> ScriptSafetyAnalysis;

pub const SAFETY_TIERS: [&str; 4] = ["safe", "moderate", "high-noise", "invasive"];

pub struct ScriptTemplate {
    pub id: &'static str,               // kebab-case, legacy ids frozen
    pub name: &'static str,
    pub category: &'static str,         // one of the ordered CATEGORIES
    pub description: &'static str,
    pub api_generation: &'static str,   // "16/17"
    pub safety_tier: &'static str,      // curated per template, never derived
    pub safety_notes: &'static str,     // why that tier, in one sentence
    pub tags: &'static [&'static str],
    pub source: String,                 // loader prelude already prepended
    pub parameter_count: usize,         // derived from the @frida-gui block
}

pub struct ScriptSafetyAnalysis { pub tier: &'static str, pub notes: Vec<String> }
```

- **Implementation hides:** embedded catalog assets (`core/script_hub/templates/`,
  `include_str!`), category ordering, the shared `hookNowOrOnLoad` prelude, the
  `@frida-gui` metadata parsing that derives `parameter_count`, and the Frida
  16/17 API alignment (deferred module hooking, DEX dump, SSL pinning, native
  trace/patch, pointer-instance reads and writes, JNI-table and `dlopen` tracing).
- **Invariant:** every shipped template parses to a valid schema, renders from its
  own defaults with no `{{…}}` left, and uses no API Frida 17 removed
  (`Module.findExportByName(null, …)`, `Memory.read*`, `Memory.write*`,
  `enumerateRangesSync`, `enumerateModulesSync`). Catalog order follows
  `CATEGORIES` and is pinned by a test. `safety_tier` is one of `SAFETY_TIERS`
  and `safety_notes` is non-empty, because a card that shows a tier with no reason
  teaches the user to ignore the badge.
- **The safety vocabulary is shared with the analysis.** `safetyTier` /
  `safetyNotes` are *curated*: they are authored next to the source and a review
  that changes a template has to re-state its risk. `analyze_script_safety` is the
  other half — a static verdict for any script, curated or pasted:
  `strip_comments_and_strings` first, then the ordered `SAFETY_SIGNALS`
  (`Interceptor.attach`, `Java.use(`, `enumerateLoadedClasses`, …, strongest
  last), then the output-volume and timer rules. The strongest signal wins, notes
  are de-duplicated and capped, and an unknown tier ranks lowest, so two verdicts
  compare without the caller knowing the words. Saved scripts report it as
  `safety`; hub templates already carry their curated pair.
- **Depth:** growing the hub is data, not code — one table row and one asset. The
  UI never knows where a template came from.

### 4.11 `commands` — the IPC adapter (M1)

```rust
#[tauri::command]
pub async fn session_start(state: State<'_, AppState>, req: StartRequest)
    -> Result<SessionInfo, AppError>;
```

- **Implementation hides:** DTO ↔ domain conversion, boundary validation, state
  lookup, event emission (`app:log`, `session:updated`, `session:log`,
  `runtime:progress`), and error mapping.
- **Invariant:** a command contains no business logic and no direct process or
  file access. Deleting a command must not delete behaviour, only transport.
- **Depth:** intentionally shallow. It is an adapter at the IPC seam, and it
  earns its place by keeping every other module ignorant of Tauri.

### 4.12 `operations` — the eighteen palette operations (M2)

```rust
pub struct Operations { /* adb, toolchain, preflight, diagnostics, executor */ }

impl Operations {
    pub async fn run(&self, id: &str, serial: Option<&str>)
        -> Result<OperationOutput, AppError>;
}

pub struct OperationOutput { pub id: OperationId, pub ok: bool,
                             pub summary: String, pub lines: Vec<String> }
```

- **Implementation hides:** the eighteen-item allowlist (`OperationId::ALL`, with
  `parse`, `as_str`, and `requires_device`), which core call answers each id, the
  `logcat` keyword filter, the CLI argument vectors, and the `Outcome` → redacted
  `OperationOutput` mapping.
- **Invariant:** the caller supplies an **id** and a **serial**, never a command.
  No argv, path, or property is built from request text, and the serial is only
  ever its own `adb -s` argument. Every line is published through the
  `LogBuffer`, so the returned `lines` are the stored, scrubbed, classified ones —
  the terminal, `log_list`, and the support bundle show the same text.
- **Contract:** an id outside the eighteen, or a device-bound id with no serial,
  is `params_invalid` and spawns nothing. A device or CLI failure is `ok: false`
  with the cause in `lines`, because that failure is what the shortcut was used to
  find.
- **Depth:** one command, one allowlist, eighteen behaviours composed from four
  modules. `frida-ps` and `frida-ls-devices` reuse the `adb` executor
  (`CommandSpec` + `ProcessExecutor`), so there is one implementation of "spawn,
  cap, terminate the tree".
- **Tests:** the allowlist, wire form, and id rejection as pure cases in
  `core/operations/tests.rs`; each id, the redaction, and the boundary refusals end
  to end against a scripted device in `commands/diagnostics/tests.rs`; the
  registration in `commands/ipc_tests.rs`.

### 4.13 `mcp` — the built-in agent endpoint (Stages 1–2)

```rust
pub struct McpServer { /* shared handles + the live listener */ }

impl McpServer {
    pub fn new(deps: McpDeps, initial: McpConfig) -> Self;
    pub async fn start(&self, config: McpConfig) -> Result<McpStatus, AppError>;
    pub async fn stop(&self) -> McpStatus;
    pub fn stop_blocking(&self);
    pub fn update_auth(&self, require_auth: bool, auth_token: String);
    pub fn status(&self) -> McpStatus;
    pub fn generate_token() -> String;
}

pub struct McpDeps { /* storage, toolchain, adb, frida, preflight, operations,
                        diagnostics, codeshare, versions, save_settings */ }

pub struct McpStatus { pub running: bool, pub host: String, pub port: u16,
                       pub endpoint_url: String, pub require_auth: bool,
                       pub auth_token: String, pub total_calls: u64,
                       pub last_tool: Option<String>, pub last_call_at: Option<String>,
                       pub last_error: Option<String>, pub tool_count: usize }
```

- **Implementation hides:** the HTTP/1.1 transport (`mcp/http.rs`: one request per
  connection, 16 KiB head, 4 MiB body, 30 s deadline, `Connection: close`), the
  JSON-RPC dispatcher (`mcp/protocol.rs`), the 32-tool registry and its schemas
  (`mcp/tools.rs` and `mcp/tools/*.rs`), the four resources and two prompts
  (`mcp/resources.rs`), the DNS-rebinding guard, the constant-time token compare,
  and the token generator (`RandomState` + `Sha256`, no CSPRNG dependency).
- **Invariant:** the listener binds `127.0.0.1` only — [`McpServer::start`] has no
  host parameter — and the token never reaches a log line: it is registered as a
  diagnostic secret and `get_settings` returns `[redacted]` in its place.
- **Layering:** this module sits *beneath* `state.rs`. It holds core handles and a
  `save_settings` callback instead of `AppState`, so `core/` still never imports
  Tauri; `AppState` constructs the server and `lib.rs` starts it only once the
  shell is opening, so building state in a test never binds a port.
- **Contract:** `get_workbench_status`, `list_devices`, `run_preflight`,
  `start_frida_server`, `start_session`, `read_session_logs`, `stop_session` cover
  the documented workflow, and `initialize` explains that order in its
  `instructions`. A tool failure is a result with `isError: true` carrying the
  `AppError` envelope; an unknown tool, resource, prompt, or method is a JSON-RPC
  error. `GET /mcp` answers `405` with `Allow: POST, OPTIONS` (no SSE stream).
- **One envelope, whichever tool answered.** Every successful result is a JSON
  object carrying `ok: true`; every refused call is the serialised `AppError` with
  `ok: false` and `isError: true`, so an agent branches on `result.ok` without
  knowing which tool it called. A tool that needs context beside the failure — a
  `sessionId`, collected `crashEvidence` — merges it into the same object, and the
  error's own fields always win. A tool that reports its own `ok` (the diagnostic
  operation) keeps the value it produced.
- **Settings an agent may change are the settings the panel writes.**
  `update_settings` merges a partial document and covers the `logging` block
  (`mode` `off`/`app_dir`/`custom_dir`, `customDir`, `maxFileMb`) beside
  `toolchain`, `mcp`, and `connection`, and `save_profile` accepts `extraArgs`.
  Because a schema field and a `Settings`/`ProfileSaveRequest` field are the same
  name, an agent can reach nothing the workbench could not, and the tool count
  stays 32.
- **Reading logs is one rule, not two.** `read_session_logs` and
  `run_and_collect_logs` share `tools/session_logs.rs`: pipe (`stream`), runner
  chrome (`includeMeta`, off by default because the CLI banner is not script
  output), substring (`query`), and two regexes (`regex`, `excludeRegex`,
  `regex_lite`, refused with the compile error when one does not parse), applied in
  that order. Both answer `entries` as the log key, plus `matched`, `truncated`,
  `nextSeq`. `dedupe` collapses consecutive identical lines into one entry with
  `repeatCount`, and `aggregate` groups matches by event key (structured
  `payload.kind`/`payload.type`, a `kind=…` token, the `[tag]` prefix, or the pipe),
  sorted by count descending then by key so two runs answer identically.
- **Waiting is bounded.** `waitMs` is clamped per tool, not per call:
  `run_and_collect_logs` 120 s, `read_session_logs` 60 s, and a start or restart
  waits at most 30 s for `wait_ready`; every RPC and evaluation timeout is
  100..=60 000 ms with a 10 s default. `run_and_collect_logs` stops early on exit or
  when `maxLines` are in, and `stopAfterWait` is what a one-shot hook wants.
- **Two guardrails make the session tools safe for an agent.** A target that
  already has a live session is refused unless `force` is true — two Frida agents
  on one ART runtime overwrite each other's Java hooks — and the refusal names the
  live sessions so the caller can `call_rpc`, `eval_in_session`, or
  `restart_session` instead. A failed attach collects redacted crash evidence when
  `collectCrashOnFailure` is true (default), so the answer explains *why* the
  process is gone. `checkServerReady` (default true) turns a stopped or mismatched
  `frida-server` into an actionable refusal before anything is spawned.
- **Remote mode is one argument, not a second tool set.** `list_processes`,
  `get_server_status`, `run_preflight`, `repair_preflight`, `start_session`,
  `run_and_collect_logs`, and `restart_session` accept optional `remoteHost` and
  `token` arguments. The saved `connection` block is the default, so an agent told
  "the app is in remote mode" needs no endpoint; an explicit `remoteHost` wins, and
  the saved token is inherited only for the host it belongs to. `serial` becomes
  optional exactly when an endpoint resolves, the streamed tools report the same
  `remote:<host>` identity the engine files a session under, the token is
  registered with the log ring before the process exists, and `update_settings`
  accepts the `connection` block while returning its token as `[redacted]` —
  echoing the marker back preserves the stored one and `""` clears it.
- **Gadget and USB iOS reuse the same argument.** `list_apps` joins the endpoint
  tools and accepts `remoteHost`/`token`, so it answers for a remote server, a
  Gadget, and a USB iPhone with `frida-ps -ai`; `isGadget` (or a saved Gadget
  mode) defaults the endpoint to `127.0.0.1:27042` and lets `start_session`,
  `run_and_collect_logs`, and `restart_session` omit `serial`, `target`, and
  `targetKind`, which default to `gadget:<host>` and `Gadget` / `name`. The
  readiness pre-check asks `gadget_server_status` for a Gadget and
  `usb_frida_server_status` for a USB iPhone, and the pre-flight context carries
  the detected `DevicePlatform` so an iPhone run never probes `adb`.
- **The rest of the surface.** `collect_crash_evidence` and
  `inspect_apk_protections` expose the `adb` evidence calls (the crash answer is
  redacted; the protection answer carries `safeToHookAppClasses` and per-vendor
  `hookAdvice`); `run_diagnostic_operation` accepts only an id from the
  eighteen-item `OperationId::ALL` enum, never a command, and refuses an unknown id
  by listing the ones it should have named; `list_profiles` replaces source with a
  byte count unless `includeSource` is true and, with `checkTargetValidity`, adds
  `targetValidity: {valid, reason}` resolved once per device rather than once per
  profile; `save_profile` validates `variables` against the script's `@frida-gui`
  schema before the profile is written.
- **Depth:** 32 tools, one registry, one dispatcher, one listener. A new tool is a
  schema plus a delegating function; a tool cannot be advertised without an
  implementation because both come from the same table.
- **Control surface:** the four IPC commands (`mcp_status`, `mcp_start`,
  `mcp_stop`, `mcp_rotate_token`) are thin adapters over this module. A start
  request may override `port`, `requireAuth`, and `enabled`; each supplied field
  is persisted through `AppState::save_settings` before the listener binds, so the
  panel's "save and apply" and the next launch cannot disagree. The panel's client
  snippets are generated in the pure `frontend/src/domain/mcp-config.ts`, so no
  configuration text is stored twice.
- **Tests:** `core/mcp/tests.rs` drives a real socket on `127.0.0.1:0`: initialize
  negotiation, ping, a 32-tool schema audit, resource and prompt reads, the 401
  and 403 guards, an end-to-end authorized session of script and settings calls
  (including the redaction), the `start_session` refusal when `frida-server` is
  stopped, and idempotent `stop`. `commands/mcp/tests.rs` dispatches all four
  commands through the production handler on a discovered ephemeral port, so the
  wire shape, the port refusal, and the rotated token's redaction are proven at
  the same seam the panel uses.

### 4.14 `updater` — verified release installs (Stages 1–2)

```rust
impl Updater {
    pub fn new(platform: Arc<dyn Platform>, sink: Arc<dyn EventSink>) -> Result<Self, AppError>;
    pub fn with_transport(platform: Arc<dyn Platform>, sink: Arc<dyn EventSink>,
                          transport: Arc<dyn UpdateTransport>) -> Self;
    pub fn check(&self, current_version: &str) -> Result<UpdateCheckResult, AppError>;
    pub fn install(&self, request: &UpdateInstallRequest) -> Result<UpdateInstallOutcome, AppError>;
    pub fn set_proxy(&self, proxy_url: &str) -> Result<(), AppError>;
}

pub fn allowlisted_external_url(raw: &str) -> Result<String, AppError>;
pub fn is_newer_version(current: &str, latest: &str) -> bool;
pub fn parse_sha256sums(contents: &str, filename: &str) -> Option<String>;
```

- **Implementation hides:** the GitHub release feed shape, asset selection (the
  `*-setup.exe` and `SHA256SUMS` assets), version parsing (`v?X.Y.Z(-pre)`, stable
  above its own prerelease), the checksum-list format, the download/verify/rename
  sequence, and the `reqwest` client (rustls, the saved proxy, a 30 s metadata
  deadline, a 10 min download deadline, a 2 MiB metadata cap, a 50 MiB installer
  cap).
- **Invariant:** the checksum list is fetched **before** any installer byte, and a
  missing, malformed, or non-matching digest deletes the `.part` file and fails
  with `checksum_mismatch` — there is no unverified install path. A download URL
  must be an asset of a release of this repository, and a browser may be opened on
  only two origins: this repository and `linux.do`.
- **Layering:** the installer is written to `<cache>/updates`, renamed into place
  only after verification, and started through `Platform::launch_installer`, so
  only `platform/` knows that Windows runs an `.exe` and UNIX cannot. A failed
  launch is reported (`launched: false` plus the release page), not raised: the
  verified file is already on disk.
- **Control surface:** three IPC commands are thin adapters over this module.
  `app_open_url` (in `commands/health.rs`, beside the shell identity it belongs
  with) refuses anything outside [`allowlisted_external_url`] before the shell sees
  it; `update_check` reports this build's version beside the newest published one;
  `update_install` takes the five fields the check reported rather than "the newest
  release", so a publication between the check and the click cannot swap the
  artifact under the user. Both updater commands run through `super::blocking`, so
  a 50 MiB download never stalls an async worker.
- **Tests:** offline, against an injected transport — allowlisted URLs, version
  ordering, both `SHA256SUMS` spellings, check (newer / already latest / newer but
  unverifiable), install (verified + launched, missing digest fails before the
  download, tampered bytes deleted, path-traversal name refused, proxy rebuild).
  `commands/updater/tests.rs` repeats the two commands and the three-way wire shape
  (check, verified install, refused tampered install) through the command seam.

---

## 5. Dual-Mode Elastic Toolchain

"Elastic" means resolution is **per tool**, not per install: `adb` may come from
the system while `frida` comes from the managed directory. There is no
all-or-nothing bundle.

### 5.1 Resolution precedence

| #   | Source                          | Rule                                                                                                                                     | On failure                                                     |
| --- | ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| 1   | **Custom override**             | Settings path for that tool. Must exist, be executable, and pass a version probe.                                                        | Hard error with "reset override" recovery. Never fall through. |
| 2   | **System — PATH**               | First match on the process `PATH` (`.exe` suffix on Windows).                                                                            | Continue.                                                      |
| 3   | **System — active venv**        | `VIRTUAL_ENV` (Windows: `Scripts`, Unix: `bin`). Matters for GUI launches that inherit no activated shell.                               | Continue.                                                      |
| 4   | **System — conda**              | `CONDA_PREFIX` and the active environment's binary directory.                                                                            | Continue.                                                      |
| 5   | **System — pipx**               | `PIPX_HOME` / `PIPX_BIN_DIR`, then the platform's per-user pipx binary directory.                                                        | Continue.                                                      |
| 6   | **Optional managed dir**        | Only when the user opted in or set `toolchain.managedDir`. Installed by an explicit "prepare" action, never during a run.                | Continue to missing.                                           |
| 7   | **Missing**                     | Typed `toolchain_missing` error naming the tool, probes attempted, and a recovery action.                                                | Fail the command.                                              |

Version probing: `adb version`, `frida --version` (and `frida-ps --version` when
present), each with a deadline and no console window. Probes are cached for the
life of a snapshot and invalidated when an override or managed install changes.
The snapshot is always visible in the UI, with the source label, so a surprising
version is explainable before a run.

### 5.2 Managed directory (opt-in)

```
AppCache/toolchain/managed/
  adb/<version>/...            # the extracted archive
  adb/<version>/meta.json      # tool, version, executable, source, sha256, installedAt
  frida/<version>/...
```

Installation is explicit (`toolchain_prepare`), reports through
`runtime:progress`, verifies the archive digest before extraction, refuses path
traversal in archives, and activates the new version only after a successful
probe. Removal is safe at any time; the resolver falls back down the ladder.

### 5.3 On-demand single-ABI server cache

```
AppCache/toolchain/server/
  <frida-version>/
    <abi>/frida-server          # exactly one executable
    <abi>/meta.json             # sha256, assetSha256, size, source, fetchedAt, abi
```

Flow:

1. Read the device ABI (`getprop ro.product.cpu.abi`) and normalise
   `arm64-v8a → android-arm64`, `armeabi-v7a → android-arm`,
   `x86 → android-x86`, `x86_64 → android-x86_64`. Unknown ABI fails with
   `abi_unsupported`; there is no "best guess".
2. Require the desktop Frida version, then look for
   `server/<version>/<abi>/frida-server`. A cache hit re-verifies the digest
   before use.
3. On miss, fetch **only that ABI** from the configured mirror base URL (default:
   official GitHub releases), honouring the OS system proxy — registry,
   `system-configuration`, or the `*_PROXY` variables, via reqwest's
   `system-proxy` feature — and an explicit proxy setting. Downloads stream to a
   temp file in the cache, with progress events. A missing digest or an unusable
   pinned version is rejected before any bytes are requested.
4. Verify SHA-256 against the release metadata digest, or the pinned index entry
   shipped with the app when the host publishes no digest. **Fail closed:** no
   digest means no install, and a mismatch deletes the temp file and reports
   `checksum_mismatch`.
5. Atomically rename into place, write `meta.json`, and hand the path to the
   server manager. Nothing is executed before step 4 succeeds.

Only the ABI in use is ever downloaded; changing devices fetches at most the
new ABI. Nothing here is committed to Git.

### 5.4 Version consistency

The desktop CLI version and the device server version must be **exactly equal**.
Preflight reports the pair and offers the one-click repair: stop the running
server, fetch the matching single ABI, push, restart, re-probe. Managed mode
pins the pair together; system mode follows whatever the user's CLI reports and
fetches the matching artifact on demand.

---

## 6. Tauri 2 IPC contract

### 6.1 Principles

- Commands are **transport**, never behaviour. Each one is a thin adapter over a
  core module.
- Every command returns `Result<T, AppError>` and can therefore fail usefully.
- Command names are `snake_case`; JSON fields are `camelCase`
  (`#[serde(rename_all = "camelCase")]`); identifiers are strings at the
  boundary and newtypes inside.
- A command with a payload takes exactly **one** argument, and it is named
  `request`. In Tauri 2 the parameter identifier *is* the JSON wire key, so one
  command named `context` or `settings` would break a client that sends
  `{ request }` for all of them; `commands::ipc_tests` dispatches real invokes
  through the production handler to keep that true.
- The frontend mirrors DTOs in `frontend/src/ipc/types.ts`. Changing a DTO means
  changing both sides and this table in the same commit.
- Long-running work is a cancellable job keyed by session id or job id, never a
  blocking call on the UI thread.

### 6.2 Commands

The handler registers **52 commands**: 51 domain commands plus the M0 shell
tracer bullet `get_app_info`. The M3 additions are `script_hub_list` (the embedded
Frida 16/17 catalog), the local-script and profile groups, CodeShare review and
trust, and the settings/toolchain switching commands. The Stage 2 MCP additions
are `mcp_status`, `mcp_start`, `mcp_stop`, and `mcp_rotate_token` — four commands
over one core module (§4.13) so the settings panel and the agent endpoint read the
same `McpStatus`. Version 2.0.1 adds three: `app_open_url` (the updater's two-origin
allowlist, §4.14), `update_check`, and `update_install`. Version 2.0.3 adds four
session commands — `session_call_rpc`, `session_eval`, `session_rpc_exports`, and
`session_export_logs` — so the workbench can drive a live script and keep a run's
complete output. The table below is the complete contract; `lib.rs`'s
`EXPECTED_COMMANDS` and `commands::ipc_tests` hold it to that count and to the
single-`request`-argument rule.

| Group       | Command                                                                                                     | Request → Response                                                          | Module        |
| ----------- | ----------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ------------- |
| Shell       | `get_app_info`                                                                                              | `()` → `AppInfo`                                                            | health        |
| Shell       | `app_open_url`                                                                                              | `{ url }` → `()`                                                            | updater       |
| Toolchain   | `toolchain_snapshot`                                                                                        | `()` → `ToolchainSnapshot`                                                  | toolchain     |
| Toolchain   | `toolchain_set_override`                                                                                    | `{ tool, path? }` → `ToolchainSnapshot`                                     | toolchain     |
| Toolchain   | `toolchain_prepare`                                                                                         | `{ tool, version?, url?, digest? }` → `ToolchainSnapshot`                   | toolchain     |
| Server      | `server_ensure`                                                                                             | `{ abi, version?, digest?, url? }` → `ServerArtifact`                       | toolchain     |
| Device      | `device_list`                                                                                               | `()` → `Device[]`                                                           | adb           |
| Device      | `device_apps`                                                                                               | `{ serial?, remoteHost?, token?, includeSystem? }` → `AppEntry[]`            | adb           |
| Device      | `device_processes`                                                                                          | `{ serial?, remoteHost?, token? }` → `ProcessInfo[]`                        | adb           |
| Server      | `server_status`                                                                                             | `{ serial?, remotePath?, remoteHost?, token? }` → `ServerStatus`            | adb           |
| Server      | `server_start`                                                                                              | `{ serial, localPath?, remotePath?, forceRestart? }` → `ServerStatus`       | adb           |
| Server      | `server_stop`                                                                                               | `{ serial }` → `ServerStop`                                                 | adb           |
| Session     | `session_start`                                                                                             | `SessionStartRequest` → `SessionInfo`                                       | frida         |
| Session     | `session_stop`                                                                                              | `{ sessionId }` → `SessionInfo`                                             | frida         |
| Session     | `session_restart`                                                                                           | `{ sessionId, scriptSource?, scriptName?, values?, extraArgs? }` → `SessionInfo` | frida     |
| Session     | `session_list`                                                                                              | `()` → `SessionInfo[]`                                                      | frida         |
| Session     | `session_logs`                                                                                              | `{ sessionId, afterSeq? }` → `SessionLogEntry[]`                            | frida         |
| Session     | `session_call_rpc`                                                                                          | `{ sessionId, method, args?, timeoutMs? }` → `Value`                        | frida         |
| Session     | `session_eval`                                                                                              | `{ sessionId, code, timeoutMs? }` → `Value`                                 | frida         |
| Session     | `session_rpc_exports`                                                                                       | `{ sessionId, timeoutMs? }` → `string[]`                                    | frida         |
| Session     | `session_export_logs`                                                                                       | `{ sessionId, destination? }` → `LogExportOutcome`                          | frida         |
| Preflight   | `preflight_run`                                                                                             | `PreflightRequest` → `PreflightReport`                                      | preflight     |
| Preflight   | `preflight_repair`                                                                                          | `{ checkId, context }` → `PreflightReport`                                  | preflight     |
| Script      | `script_parse`                                                                                              | `{ source }` → `ParameterSchema?`                                           | script_params |
| Script      | `script_hub_list`                                                                                           | `()` → `ScriptTemplate[]`                                                   | script_hub    |
| Script      | `script_local_list`                                                                                         | `()` → `LocalScript[]`                                                      | storage       |
| Script      | `script_local_save`                                                                                         | `ScriptSaveRequest` → `LocalScript`                                         | storage       |
| Script      | `script_local_delete` / `script_local_record_run`                                                           | `{ id }` → `()`                                                             | storage       |
| Script      | `script_import`                                                                                             | `{ path }` → `ImportedScript`                                               | storage       |
| Profile     | `profile_list` / `profile_last`                                                                             | `()` → `Profile[]` / `Profile?`                                             | storage       |
| Profile     | `profile_get` / `profile_delete` / `profile_mark_run`                                                       | `{ id }` → `Profile` / `()` / `Profile`                                     | storage       |
| Profile     | `profile_save`                                                                                              | `ProfileSaveRequest` → `Profile`                                            | storage       |
| Settings    | `settings_get` / `settings_save`                                                                            | `()` / `Settings` → `Settings`                                              | storage       |
| MCP         | `mcp_status`                                                                                                | `()` → `McpStatus`                                                          | mcp           |
| MCP         | `mcp_start`                                                                                                 | `{ port?, requireAuth?, enabled? }?` → `McpStatus`                          | mcp           |
| MCP         | `mcp_stop` / `mcp_rotate_token`                                                                             | `()` → `McpStatus`                                                          | mcp           |
| CodeShare   | `codeshare_search`                                                                                          | `{ query?, page? }` → `SearchResult`                                        | codeshare     |
| CodeShare   | `codeshare_project`                                                                                         | `{ reference }` → `SharedProject`                                           | codeshare     |
| CodeShare   | `codeshare_trust`                                                                                           | `{ reference, fingerprint }` → `TrustState`                                 | codeshare     |
| Diagnostics | `diagnostics_classify`                                                                                      | `{ source?, message }` → `DiagnosticFinding?`                               | diagnostics   |
| Diagnostics | `diagnostics_run_operation`                                                                                 | `{ id, serial? }` → `OperationOutput`                                       | operations    |
| Diagnostics | `diagnostics_bundle`                                                                                        | `{ destination, device?, serverLog?, logcat? }` → `BundleOutcome`           | diagnostics   |
| Logs        | `log_list` / `log_clear`                                                                                    | `{ afterSeq? }` / `()` → `LogEntry[]` / `()`                                | diagnostics   |
| Updater     | `update_check`                                                                                              | `()` → `UpdateCheckResult`                                                  | updater       |
| Updater     | `update_install`                                                                                            | `{ version, installerName, installerUrl, sha256SumsUrl, releaseUrl }` → `UpdateInstallOutcome` | updater |

Every command returns `Result<T, AppError>`. Response DTOs are the core modules'
own serialisable values (`Device`, `SessionInfo`, `Profile`, `Settings`,
`ToolchainSnapshot`, …), so a shape is declared once; `commands/dto.rs` owns the
request types, plus adapter DTOs for the four core values that stay internal
(`ImportedScript`, `PreflightContext`, `BundleRequest`, `DeviceReport`).

M0 `AppInfo` is the shell identity: `name`, `version`, `platform`, `arch`,
`fridaTargetVersion` (from `FRIDA_VERSION`), `toolchainMode`. The Android app-list
entry that `device_apps` returns is `adb::AppEntry` (`core/adb.rs`), so
`frontend/src/ipc/types.ts` keeps exactly one `AppInfo`.

Refinements made when the commands landed, each because the original row could not
carry the behaviour it named:

- `toolchain_prepare` and `server_ensure` take the artifact `url` and `digest`.
  Both fail closed without a digest, so a request that names neither is refused
  before any byte is downloaded rather than by a silent download.
- `server_stop` returns `ServerStop { wasRunning, detail }`, not `ServerStatus`:
  the answer to "stop it" is what happened, not a re-read of the device.
- `server_start` gains `localPath?` and `forceRestart?`, because a start may push
  the verified single-ABI artifact and may restart a server that already matches.
- `device_apps` takes `remoteHost?` and `token?` like `device_processes`: a remote
  endpoint, a Gadget, and a USB iPhone all answer with `frida-ps -ai`, so `serial`
  is required only in USB Android mode. `device_processes` and `server_status`
  route a USB iPhone to `frida_processes` / `usb_frida_server_status`, and
  `server_start` / `server_stop` refuse one with `params_invalid`, naming the
  LaunchDaemon and Sileo that actually own that binary: `adb` cannot reach it, so
  a transport failure would misdescribe the problem. The refusal happens before
  any child is spawned.
- `SessionStartRequest` and `PreflightRequest` carry `isGadget?` (the pre-flight
  context also carries `platform?`), so one call can address a gadget even when
  the saved mode is USB. A gadget request needs no serial — the loopback
  endpoint is the default — and a blank target becomes `Gadget` / `name` at the
  boundary instead of a `params_invalid` refusal.
- `script_import` takes `{ path }` and returns `ImportedScript`. The file picker
  belongs to the frontend, so no dialog plugin crosses this seam, and the size,
  UTF-8, and regular-file checks stay in `storage`.
- `device_list` reports a `platform` (`android` / `ios`, defaulting to `android`)
  and, when the transport names one, an `osVersion`. The list is the union of
  `adb devices -l` and `frida-ls-devices`, so a USB iPhone — which has no `adb`
  channel at all — appears even on a host with no `adb`, and an `adb` failure is
  only reported when Frida sees nothing either. The last scan is cached in `Adb`
  (`is_ios_serial`), so pre-flight, commands, and MCP tools know which probe a
  serial needs without a second device scan.
- `script_local_delete` and `script_local_record_run` answer `()`; a deleted or
  already-gone script has no payload worth inventing.
- `codeshare_search` defaults `query` to `""` (browse) and `page` to `1`.
- `diagnostics_bundle` names only what it collects; `appVersion` is filled from the
  crate manifest, so the bundle cannot misreport the build.
- `diagnostics_run_operation` is one command, not eighteen: `id` is a
  strictly-allowlisted string union of the eighteen palette operations, so the
  allowlist lives in `core/operations.rs` where it can be unit-tested, and an id
  outside it is `params_invalid` naming the ids that work. `serial` is required by
  every id except `toolchain-report`, `frida-devices`, and `frida-smoke-usb`. It
  returns `ok: false` with the redacted cause instead of an error for a device or
  CLI failure, because "the server refused to start" is the answer the shortcut
  was used to get.

- `session_restart` takes four optional overrides (`scriptSource`, `scriptName`,
  `values`, `extraArgs`) and a bare `{ sessionId }` still re-runs the original
  request verbatim: only the fields a caller sends are applied, so a restart can
  re-inject with a fixed script without rebuilding the whole request.
- `session_call_rpc`, `session_eval`, and `session_rpc_exports` clamp `timeoutMs`
  at the boundary (`500..=60000`, default `10000`; `500..=30000`, default `5000`
  for the export list) instead of trusting the webview with an unbounded wait. The
  engine refuses all three on a CLI session with an error that explains why.
- `session_export_logs` defaults `destination` to
  `<log directory>/<target>_<stamp>_<sessionId>.log`. A blank `destination` is a
  request for that file, not an error. The answer `LogExportOutcome`
  (`path`, `lines`, `bytes`) reports a complete file when the session was writing
  one, and the retained ring otherwise.
- `SessionLog` (`session:log`) gained three additive optional fields:
  `eventType`, `dataBase64`, and `lineNumber`. A plain CLI line omits all three,
  so a client written before 2.0.3 still reads the event unchanged; a `send()`
  frame now carries its binary beside the payload, and a bridge `error` frame
  carries the throw's line on the event and on the retained `SessionLogEntry`.
- `Settings` gained the `logging` block and `Profile` gained `extraArgs`; both are
  serde-defaulted, so an older `settings.json` and `profiles.json` keep working.

`settings_save` is the one command whose effect reaches past its own return
value, and the order is part of the contract: the candidate is normalised, then
applied to the resolver, and only then written. A `proxyUrl` that cannot build a
client is therefore rejected before it reaches `settings.json`, so one bad value
cannot be persisted and fail every later startup; if the write itself fails, the
previous resolver configuration is restored.

The MCP group answers every call with the same `McpStatus`, so the panel renders
one shape: `mcp_status` reads it, `mcp_start` binds (restarting a live listener
on the new port) and `mcp_stop` releases it, and `mcp_rotate_token` mints, persists,
and redacts a fresh bearer token. `mcp_start` persists the fields its optional
request overrides before it binds — a port `1024..=65535` is validated at the
boundary and refused otherwise — while a request that overrides nothing writes
nothing.

Validation at the boundary: non-empty serial, non-empty script source, values
matching the schema, paths inside allowed roots for import, and bundle output
inside the chosen directory. Failures are `AppError` values, not panics.

A serial is required **unless the request resolves a remote endpoint**: an
explicit `remoteHost` wins, otherwise a saved `connection.mode` of `remote` with a
non-empty `remoteHost` supplies it (`ConnectionSettings::resolve`). The saved token
is inherited only for the host it belongs to, and every request-supplied token is
registered with the diagnostics ring before anything is spawned, so it can never
reach a log line, an error detail, or a support bundle. `session_start`,
`preflight_run`, and `preflight_repair` follow the same rule, and a remote session
is filed under `remote:<host>` so it needs no serial at all.

`update_install` takes the five fields `update_check` reported rather than "the
newest release": the installer is identified by name and by the digest published
in that release's `SHA256SUMS`, so a release published between the check and the
click cannot swap the artifact under the user. Both updater commands run on a
blocking task, and neither response carries a token or an installer byte.

A third mode sits beside `usb` and `remote`: `connection.mode` may be `gadget`,
which resolves to a `frida-gadget` endpoint (`127.0.0.1:27042` until one is saved)
with `ResolvedConnection::is_gadget` set, so no consumer has to re-read the saved
setting. A gadget needs no `adb`, no root, and no `frida-server` binary, and it
cannot spawn — `StartRequest.is_gadget` defaults a blank target to the `Gadget`
process and refuses `Spawn` with `params_invalid` plus an `attach_instead`
recovery naming `Gadget`. `frida-ps`-based probes report a Frida major-version
skew as `ServerState::Mismatch` (`gadget://<host>`, `remote://<host>`,
`usb-frida://ios`) instead of `Stopped`, because the fix is a matching server
build, not a restart.

### 6.3 `AppError` envelope

```rust
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    pub code: ErrorCode,
    pub message: String,              // safe to display, already redacted
    pub detail: Option<String>,       // redacted, capped at 4 KiB
    pub recovery: Option<RecoveryAction>,
    pub retryable: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryAction {
    pub kind: RecoveryKind,           // Retry | Redetect | StartServer | FetchServer |
                                      // AttachInstead | OpenSettings | ResetOverride |
                                      // RunPreflight | ReviewScript
    pub label: String,
    pub target: Option<String>,       // check id, session id, reference, tool name
}
```

`ErrorCode` (stable, string-serialised): `toolchain_missing`,
`toolchain_version_mismatch`, `toolchain_probe_failed`, `adb_unavailable`,
`device_not_found`, `device_unauthorized`, `abi_unsupported`,
`server_not_running`, `server_version_mismatch`, `server_push_failed`,
`target_not_found`, `spawn_timeout`, `session_not_found`, `session_exited`,
`script_invalid`, `params_invalid`, `storage_corrupt`, `storage_io`,
`codeshare_unreachable`, `codeshare_fingerprint_mismatch`, `download_failed`,
`checksum_mismatch`, `cancelled`, `internal`.

TypeScript mirror:

```ts
export interface AppError {
  code: ErrorCode;
  message: string;
  detail: string | null;
  recovery: RecoveryAction | null;
  retryable: boolean;
}

export interface RecoveryAction {
  kind: RecoveryKind;
  label: string;
  target: string | null;
}
```

The envelope always carries all five fields: an absent value is `null`, never a
missing key, so the TypeScript mirror needs no optional markers. `ErrorCode` and
`RecoveryKind` both serialise as `snake_case` strings, and `RecoveryKind` is
`retry | redetect | start_server | fetch_server | attach_instead | open_settings |
reset_override | run_preflight | review_script`. Codes decide the default
`retryable` flag and the default recovery action, so a module reports a code and a
message instead of inventing UI policy.

Rules: `message` is user-facing and localisable; `detail` is for the terminal and
the bundle, is capped at 4 KiB on a UTF-8 boundary, and a raw command line may
appear in it only after path and serial redaction. Panics never cross the
boundary — the command wrapper converts them to `internal`.

### 6.4 Events

Three fields of the envelope are fixed: `seq` (monotonic per process), `at`
(RFC 3339, UTC, millisecond precision), and `payload`. Event names are
additive-only; renaming one is a breaking change. The fixed fields win any
collision with a payload field, and a payload field marked `?` is omitted when
unknown rather than sent as `null`. Emission goes through the `EventSink` trait,
so no core module imports Tauri to report progress: `commands` supplies the Tauri
sink, tests supply `RecordingEventSink`, and headless runs use `NoopEventSink`.

| Event                | Payload                                                                                             | Emitted when                                    |
| -------------------- | --------------------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `app:log`            | `{ seq, at, level, source, message, finding? }`                                                     | any application/ADB/CLI log line                |
| `session:updated`    | `SessionInfo`                                                                                       | session state, exit code, or duration changes   |
| `session:log`        | `{ sessionId, sequence?, seq, at, stream, level, message, eventType?, dataBase64?, lineNumber? }`   | per-session stdout/stderr/system line           |
| `runtime:progress`   | `{ jobId, phase, stage, version?, asset?, abi?, downloadedBytes, totalBytes?, percent?, message? }` | tool or server download/verify/install          |

```ts
type LogLevel = "debug" | "info" | "warn" | "error";
type SessionState = "starting" | "running" | "stopping" | "exited" | "failed";
type RuntimePhase = "resolve" | "download" | "verify" | "install" | "done" | "failed";
```

`app:log` is the renamed v1.0.9 `log:new`, so the log console keeps working while
the name matches the 2.0 domain. `session:updated` and `session:log` keep their
v1.0.9 names; `runtime:progress` keeps its name and gains `jobId` and `abi`.

`session:log` carries two counters, and they answer different questions. Its
envelope `seq` orders every event in the process; its `sequence` is the session's
own line number, identical to the `sequence` of the retained entry that
`session_logs` returns. A terminal tab can therefore append live events and later
merge history without duplicating or reordering a line. Both are assigned under
the same per-session lock, so the emitted order and the retained order cannot
disagree.

The three optional `session:log` fields are additive and omit themselves: a plain
CLI line carries none of them, so a client written before 2.0.3 still reads the
event it always did. `eventType` names what produced the line (`log`, `send`,
`error`, `meta`, `detached`), `dataBase64` is the bounded binary a `send()` was
given, and `lineNumber` is the script line a bridge `error` frame reported. All
three are the retained entry's own values, so history and the live event agree.

The frontend subscribes once in `lib/tauri-api.ts`, fans out to stores by event
name, and never registers ad-hoc listeners inside components. Events are
best-effort: anything needed for correctness is also returned by a command
(`session_logs`, `log_list`, `toolchain_snapshot`).

### 6.5 Lifecycle and capabilities

On startup: load settings, apply the saved overrides, mirror, proxy, and managed
directory to the resolver, and start **no** process — the first
`toolchain_snapshot` is what probes. Every event is emitted through
`bridge::TauriEventSink`, except `app:log`, which `bridge::LogBridge` routes
through the shared `LogBuffer` first: one redaction, one classification, one
sequence number per line, and `log_list` returns exactly what the terminal was
shown. On window close, `RunEvent::ExitRequested` and
`WindowEvent::CloseRequested` both run `bridge::ShutdownHook`, which stops all
sessions with a five-second deadline, removes temp scripts, and is idempotent.
The Tauri capability set is `core:default` only: no shell plugin, no dialog or
opener plugin, and no filesystem scope. The frontend picks a script path in a
plain text field and the backend validates it, so no extra capability is needed.
CSP: local scripts and styles only; inline styles are permitted because
CodeMirror injects them; no remote script or font origin.

---

## 7. Frontend architecture

### 7.1 Layers and dependency rule

```
components/  (views, no business rules; emit intents)
    ↓
stores/      (reactive state, one module per concern, commands as actions)
    ↓
ipc/client.ts     (typed commands; Tauri IPC or a labelled preview mock)
    ↓
lib/tauri-api.ts  (the only Tauri import)
    ↓
ipc/types.ts      (DTO mirrors)

domain/      (pure functions; imported by stores and components; imports none of the above)
```

A component may read a store, call an action, and render. It may not call
`invoke`, parse an `AppError`, or keep a second copy of server state. A store may
not contain JSX or Tailwind classes. `domain/` has no Vue import, which makes it
testable with plain unit tests.

The stores are module-scoped singletons, one per concern, never duplicated per
component:

| Store                   | Owns                                                                              |
| ----------------------- | --------------------------------------------------------------------------------- |
| `stores/workbench.ts`   | app identity, transport origin, selected section, collapse state, the event fan-out, and the bounded application log; overlay visibility for pre-flight, save-profile, and settings (including the selected settings tab) |
| `stores/device.ts`      | device list and selection, apps, processes, and the selected device's `frida-server` state |
| `stores/sessions.ts`    | one tab per session with a 1,000-line bounded log buffer, merged by `sequence`, plus the finding a failure line classified to |
| `stores/recovery.ts`    | the newest actionable `DiagnosticFinding` and the handler registration a recovery click dispatches through |
| `stores/preflight.ts`   | the last seven-check report, the run in flight, and the pre-inject gate           |
| `stores/workspace.ts`   | the `Settings` document, hydrated into theme, terminal height, and the pre-inject gate |
| `stores/run.ts`         | the target, injection mode, active profile, the pre-flight gate, and start/stop/restart |
| `stores/editor.ts`      | the open tabs, the active document, per-tab dirty state and bookmarks, the minimap preference, the pending line jump, the unsaved-changes question, and the debounced local draft |
| `stores/params.ts`      | the debounced `@frida-gui` schema and one typed value per declared parameter      |
| `stores/palette.ts`     | the Ctrl+K dispatch: the row in flight, the drawer reveal before an operation runs, and the navigation rows as store actions |
| `stores/alert.ts`       | the newest shell-owned `AppError` the global banner shows (`boot` → `device` → `toolchain` → `settings`) and its dismissal |
| `stores/profiles.ts`    | saved run profiles, the last-run pointer, and their storage commands               |
| `stores/scripts.ts`     | saved local scripts, the built-in hub catalog, their ordering, and the save/star/metadata/import commands |
| `stores/codeshare.ts`   | the browse page and its provenance, the reviewed project with its fingerprint and trust state, and the trust-then-adopt commands |
| `stores/toolchain.ts`   | the last `adb`/`frida`/`frida-ps` binding snapshot the sidebar strip renders, the two explicit install actions (`toolchain_prepare`, `server_ensure`), the last verified `ServerArtifact`, and the `runtime:progress` job book the Settings panels render |
| `stores/diagnostics.ts` | the redacted support bundle: the destination the user chose, the write in flight, and the outcome with its redaction count |

The **M3 slice** completed this set: profiles and one-click run, the script hub
and local library, CodeShare review/trust, and toolchain/settings switching. Its
components are `profiles/ProfileMenu`, `scripts/ScriptList`,
`scripts/ScriptLocalPanel`, `scripts/ScriptMetaDialog`, `codeshare/CodeShareDialog`,
`codeshare/FingerprintReview`, `settings/SettingsDialog`,
`settings/ToolchainSnapshotPanel`, and `settings/ServerFetchPanel`; their pure
rules live in `domain/script-catalog.ts`, `domain/profile-filter.ts`,
`domain/runtime-progress.ts`, `domain/codeshare.ts`, and
`domain/settings-tabs.ts`.

Exactly one subscription exists per event per window, opened by
`workbench.startEventBridge()` through `ipc/client.ts#subscribeAppEvents`; session
events are delegated to the session store. A concurrent or repeated start joins
the subscription already in flight, and a stop that lands mid-subscribe tears the
listeners down as soon as they attach. Failures cross every store in one shape,
because `ipc/client.ts` normalises a rejection with `lib/errors.ts` before it
returns. `dispatchRecoveryAction` in the same module is the only place a recovery
button becomes an action, and it reports an unhandled kind rather than faking a
no-op; `RecoveryHandlers` names exactly the nine handler slots, so a misspelled
key fails the build instead of becoming an `unhandled` click.

Two store rules protect data the UI cannot reconstruct. A device action captures
its serial before awaiting and discards any answer that arrives after the
selection moved, so a slow `adb` read cannot repopulate the previous device's
apps, processes, or server state. The workspace store writes `settings.json` only
after a successful read — an edit made before hydration is staged in memory and
applied on top of the document that arrives — and every write carries the
generation of the edit it snapshotted, so a slow `settings_save` never adopts an
answer older than the newest local edit. A third rule keeps pre-flight honest: the
report cache and the run in flight are keyed on the whole request (serial, mode,
target kind and value, server path), so a report for one target can never answer
another; a restart adopts the new session id `session_restart` returns, so Stop
and the next Re-inject address the live session rather than the exited one.

With no Tauri host, `ipc/preview-mock.ts` answers every command with a fixed,
obviously synthetic payload that carries a `[preview]` marker, so `npm run dev`
in a browser renders the whole workbench and a screenshot cannot be mistaken for
a live device. Store behaviour is tested at the store seam with Node's built-in
runner (`npm --prefix frontend test`), which type-strips the sources, resolves the
extensionless imports a bundler would, and mocks `ipc/client.ts` — no bundler, no
jsdom, and no browser to keep alive. `lib/errors.ts` has its own compile-time and
runtime suite in the same run.

No router. The workbench is one screen; Settings, Script Library, CodeShare, and
Preflight are overlays or sidebar panels. Deep links are not a product
requirement and a router would add a second navigation model beside the sidebar.

### 7.2 Semantic tokens (T3 Code)

Colour values exist **only** in `frontend/src/styles/tokens.css`. Components use
Tailwind utilities generated from those tokens or `var(--token)`; a hex, `rgb()`,
or named colour in a `.vue` file is a review failure (except inside
`tokens.css`).

| Token                   | Role                                             |
| ----------------------- | ------------------------------------------------ |
| `--canvas`              | application background, the lowest layer         |
| `--chrome`              | sidebar and header chrome                        |
| `--surface`             | panels, editor gutter background                 |
| `--surface-raised`      | dialogs, popovers, active rows                   |
| `--surface-hover`       | row and button hover                             |
| `--surface-active`      | pressed or pressed-and-held state                |
| `--overlay-scrim`       | backdrop behind dialogs and the command palette  |
| `--border`              | 1px separators; hierarchy comes from borders     |
| `--text`                | primary text                                     |
| `--text-muted`          | secondary labels, metadata, placeholders         |
| `--text-disabled`       | disabled labels and icons                        |
| `--accent`              | primary action, focus ring, selected state       |
| `--focus-ring`          | focus outline colour (`var(--accent)` by default)|
| `--destructive`         | stop, delete, failed state                       |
| `--warning`             | degraded state, version mismatch                 |
| `--success`             | connected, verified, running                     |
| `--code-background`     | CodeMirror canvas                                |
| `--code-gutter`         | CodeMirror line-number column                    |
| `--code-active-line`    | CodeMirror active line and its gutter element    |
| `--terminal-background` | terminal drawer canvas                           |

Tailwind v4 wiring (single entry, values swapped by theme):

```css
/* styles/base.css */
@import "./tokens.css";
@import "tailwindcss";

@theme inline {
  --color-canvas: var(--canvas);
  --color-chrome: var(--chrome);
  --color-surface: var(--surface);
  --color-surface-raised: var(--surface-raised);
  --color-surface-hover: var(--surface-hover);
  --color-surface-active: var(--surface-active);
  --color-overlay-scrim: var(--overlay-scrim);
  --color-border: var(--border);
  --color-text: var(--text);
  --color-text-muted: var(--text-muted);
  --color-text-disabled: var(--text-disabled);
  --color-accent: var(--accent);
  --color-accent-foreground: var(--accent-foreground);
  --color-focus-ring: var(--focus-ring);
  --color-destructive: var(--destructive);
  --color-warning: var(--warning);
  --color-success: var(--success);
  --color-code-background: var(--code-background);
  --color-code-gutter: var(--code-gutter);
  --color-code-active-line: var(--code-active-line);
  --color-terminal-background: var(--terminal-background);
  --font-sans: var(--font-ui);
  --font-mono: var(--font-code);
}

/* styles/tokens.css — dark is the default palette */
:root,
:root[data-theme="dark"] { color-scheme: dark; --canvas: #0b0c0e; /* ... */ }
:root[data-theme="light"] { color-scheme: light; --canvas: #f6f7f9; /* ... */ }
```

`@theme inline` keeps every utility pointing at the runtime variable, so a theme
switch repaints without rebuilding CSS. Font stacks are declared once in
`tokens.css`; `--font-ui` / `--font-code` are one-level aliases so the font
utilities never self-reference.

Dark is the default. The theme store writes `data-theme="light|dark"`; the
`system` preference resolves through `matchMedia("(prefers-color-scheme: dark)")`
and keeps listening. Components never branch on the theme.

Visual rules: 1px borders instead of shadows and cards; `lucide` line icons at
1.5px stroke; sans for UI and `JetBrains Mono` for code, logs, versions, and
paths; focus is always visible via `--accent`; motion is limited to 120–160 ms
opacity/transform and respects `prefers-reduced-motion`.

### 7.3 Three-region workbench

```
┌──────────────────┬──────────────────────────────────────────────────────────────┐
│ Sidebar          │ WorkbenchHeader                                              │
│ (collapsible)    │ target · Attach/Spawn · preflight badge · Inject/Stop/Save   │
│                  ├───────────────────────────────────────────┬──────────────────┤
│ DeviceSwitcher   │ ScriptEditor (CodeMirror 6)               │ ParameterBar     │
│ Profiles         │                                           │ (collapsible)    │
│ Targets          │                                           │                  │
│ Scripts          ├───────────────────────────────────────────┴──────────────────┤
│                  │ TerminalDrawer (resizable, collapsible)                      │
│ Toolchain status │ Session tabs · log stream · filters · error recovery         │
└──────────────────┴──────────────────────────────────────────────────────────────┘
```

| Region              | Components                                                                                       | Owns                                                                              | Line budget |
| ------------------- | ------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------- | ----------- |
| **Sidebar**         | `layout/Sidebar`, `layout/SidebarPanel`, `device/DeviceSwitcher`, `profiles/ProfileMenu`, `targets/TargetList`, `scripts/ScriptList`, `scripts/ScriptLocalPanel` | device selection, root/ABI/server capsules, context tree with profile search, toolchain status | 350 each    |
| **WorkbenchHeader** | `layout/WorkbenchHeader`, `layout/RunExtraArgsPopover`, `targets/TargetPicker`, `preflight/PreflightDialog`                     | target selector, mode switch, extra CLI flags, preflight badge, inject/stop/reinject/reinject-code/run-last, save profile | 360 each    |
| **Editor**          | `editor/EditorSurface`, `editor/EditorTabBar`, `editor/EditorToolbar`, `editor/CodeMirrorEditor`, `editor/EditorMinimap`, `editor/UnsavedChangesDialog`, `editor-extensions`, `editor-bookmarks`, `params/ParameterBar`, `params/ParameterField` | CodeMirror instance, per-tab states, tabs/close questions, find/format/save, bookmarks, minimap, debounced schema refresh, parameter values | 400 each    |
| **TerminalDrawer**  | `layout/TerminalDrawer`, `terminal/SessionTabs`, `LogStream`, `LogFilterBar`, `SessionReplBar`, `SessionReplResult`, `ErrorRecoveryBar` | per-session tabs, live logs, filtering, hexdump and line jumps, the bridge console, recovery actions, drag height | 360 each    |
| **Overlays**        | `common/ModalSurface`, `profiles/SaveProfileDialog`, `scripts/ScriptMetaDialog`, `command-palette/CommandPalette`, `settings/SettingsDialog`, `settings/LoggingSettingsSection`, `codeshare/CodeShareDialog`, `codeshare/FingerprintReview` | focus-trapped dialogs, run-profile save, script metadata, command search, settings (including the logging block), CodeShare browse, review-before-run | 350 each    |

Two rules make the regions agree without prop drilling. Overlay visibility —
the pre-flight dialog, the save-profile dialog, the settings dialog (with its
selected tab, so a recovery action can land on the right one), and the parameter
rail — is window state in the workbench store, so the header, a blocked
injection, and the capsules raise the same flag. A run announces its outcome
once: `stores/run.ts`
opens the pre-flight dialog on a block, opens the terminal on a start, and writes
one line for every start, stop, block, and failure. `ModalSurface` owns the scrim,
the focus trap, Escape, and focus restore, so no dialog re-implements them; a
dialog that needs a specific field focuses it with `data-autofocus`, which is how
the palette's search box takes focus without a second focus rule.

Failures with no region of their own — a handshake that never resolved, a
settings read that failed — surface in `ui/ErrorToastBanner`. `stores/alert.ts`
orders the candidates `boot` → `device` → `toolchain` → `settings`; dismissal is
per failure, not per banner: a dismissed error is filtered out before the first
candidate is picked, so closing the device failure reveals a toolchain failure
already waiting, while a fresh `AppError` object raises the banner again. The
button dispatches the same `RecoveryAction` through `stores/recovery.ts` that the
terminal bar does, so there is one recovery path rather than a toast-specific one.

`App.vue` renders `AppShell` and nothing else, so the file stays far inside its
120-line budget. `AppShell` owns the grid, region visibility, the window
lifecycle (subscribe on mount, release on unmount — the bridge re-subscribes on
every mount, only the handshake is once), and the global keybindings
(`Ctrl/Cmd+K`, `Ctrl/Cmd+B`, `Ctrl/Cmd+\``, `Ctrl/Cmd+↵`). `Ctrl/Cmd+Shift+↵` is
the different intent: re-inject the document on screen rather than the request the
session started with. Those keys are inert
while `PreflightDialog`, `SaveProfileDialog`, or `CodeShareDialog` owns the screen,
so `Ctrl+↵` cannot inject behind a modal and `Ctrl+K` cannot stack an overlay on
one. Hard
ceiling for any component is 500 lines; the target is 400. A file that
approaches the ceiling is split by region or concern, not by "helpers".

Responsive rule: at ≥1280px `ParameterBar` is a right rail; below that it
collapses into a toggleable panel under the header. `TerminalDrawer` remembers
its height in settings and clamps between 160px and 50% of the viewport.

### 7.4 CodeMirror 6 seam

`CodeMirrorEditor.vue` is the only component that constructs an `EditorView`.
Extensions are assembled in `editor/editor-extensions.ts`: JavaScript language,
history/keymap, the search and replace panel (`@codemirror/search`) with Chinese
panel phrases through `EditorState.phrases`, Frida completion
(`@codemirror/autocomplete` over the pure catalog in
`domain/frida-completions.ts`), and a theme built from the semantic tokens
(colours as `var(--token)`, theme and locale changes through `Compartment`s so
CodeMirror's own `dark` facet and its panel copy follow the shell).
`editor/editor-bookmarks.ts` owns line bookmarks and the transient jump
highlight. The editor talks to the rest of the app through props/emits —
`modelValue` in, `update:modelValue` out, plus `update:bookmarks` and
`scrollMetrics` for the minimap — and through the `EditorHandle` it
`defineExpose`s (`openFind`, `formatDocument`, `focus`, `toggleBookmark`,
`nextBookmark`, `prevBookmark`, `jumpToLine`, `scrollToRatio`) so
`editor/EditorToolbar` can reach the instance without hosting a second view.
`EditorSurface.vue` is the region that composes tabs, toolbar, canvas, minimap,
and parameter panel, so `AppShell` stays a shell.

One view holds one `EditorState` per open tab, cached by tab id and pruned when a
tab closes, so undo history, selection, scroll position, and bookmarks survive a
tab switch. `stores/editor.ts` is the authority on what each tab contains; the
view never invents a document. Unsaved state is `source !== savedSource`, not a
flag, so a save that writes the same bytes leaves the tab clean and a save that
succeeds clears the badge in place instead of reloading the document into a
second tab.

Four editor behaviours are contracts, not taste:

- **Find owns focus.** `openFind` calls `openSearchPanel` and nothing else; the
  panel focuses and selects its own query field, and pulling focus back into the
  document would leave the user typing into the code instead of the query.
- **Completion opens on purpose.** `domain/frida-completions.ts` exposes both
  `completionsFor` (what fits) and `offeredCompletions` (whether to open). An
  implicit keystroke only opens for a qualified word or a typed prefix, never
  inside a comment or string literal, and never with an empty prefix at top
  level; `Ctrl+Space` (`context.explicit`) still opens everything.
- **Opening a document never destroys work.** `openTab` switches to a tab whose
  `scriptId` already matches and appends otherwise; only a lone untouched
  `untitled.js` is replaced in place. Hub templates, imports, and CodeShare
  scripts arrive with `savedSource = source` so previewing one is not an edit.
- **Closing a dirty tab is a question.** `requestCloseTab` is the only close
  path: a clean tab closes at once, a dirty tab opens `UnsavedChangesDialog` with
  save-and-close, discard, and cancel. A failed save keeps the tab. `Ctrl+S`,
  `Ctrl+W`, `beforeunload`, and the tab strip all go through the same two
  actions, and the debounced draft (`frida-gui.editor-drafts.v1`, `<= 512 KiB`) is
  flushed before the window goes.

Schema parsing is debounced (300 ms) and performed by `script_parse`, keeping the
pragma implementation entirely out of the frontend. `params/ParameterBar` owns
that debounce — it stays mounted while hidden, so an edit refreshes the schema even
when the form is closed — and renders `string`, `number`, `boolean`, and `select`
controls from `ParameterSchema`. `domain/param-form.ts` owns the rules: `hasDefault`
is what separates a declared `false`/`0`/`""` from an omitted default, a
whitespace-only string is blank exactly as `script_params` treats it, and
submission carries types rather than strings. The raw text of a number box lives in
`stores/params.ts` beside the committed value, so a half-typed number cannot make
`parametersReady` disagree with the inline hint: an unrepresentable number commits a
blank, which keeps the previous number out of a submission, and readiness counts
every issue rather than only the missing required ones, so a red optional field
blocks Inject and the header names that field's reason. A cleared optional field
stays blank across the 300 ms re-parse instead of snapping back to its default; a
boolean never keeps a blank (it resolves to its declared default, keeping the switch
and the renderer in agreement); a parameter whose declared type changes starts again
from its declared default, value and draft included; Reset restores every declared
default. The panel is a right rail at ≥1280px and a collapsible top panel below it.
One rule keeps the debounce and an explicit parse from cancelling each other: a
scheduled refresh for the source an explicit `refreshSchema` is already awaiting is
dropped, and a schedule that does invalidate an in-flight parse for another source
clears `parametersParsing` itself. Without it, loading a profile — which changes the
document, then awaits a parse of it — lets the panel's own watcher bump the parse
ticket, and the awaited answer is discarded while `parsing` stays true until the
timer fires.
`domain/frida-completions.ts` also carries the `@frida-gui` pragma snippet and the
whitespace-only formatter the toolbar's Format action applies as one undoable
transaction. The editor chunk is lazy loaded (`defineAsyncComponent`) so first paint
does not pay for it.

### 7.5 Command palette (Ctrl+K)

The palette is a single overlay over a static catalog in
`domain/command-catalog.ts`. It carries the eighteen v1.0.9 operations, so the
diagnostic surface does not regress:

`device-abi`, `android-version`, `root-check`, `toolchain-report`,
`frida-server-pid`, `frida-server-user`, `frida-server-path`,
`frida-server-version`, `frida-compat-report`, `frida-server-start`,
`frida-server-stop`, `frida-server-log`, `frida-logcat`, `adb-forward-frida`,
`frida-devices`, `frida-smoke-usb`, `frida-processes`, `frida-apps`.

Each entry has `id`, `title`, `group` (Diagnostics / Server / Device / Run),
`keywords`, `enabled(state)`, and `run(context)`. Palette navigation commands
(toggle sidebar, toggle terminal, switch theme, clear the log, save profile, run
the last profile, run pre-flight, open the CodeShare browser, open settings,
export the diagnostic bundle) are grouped separately and do not count toward the
eighteen. The
availability predicate mirrors the backend exactly: the three device-free ids
(`toolchain-report`, `frida-devices`, `frida-smoke-usb`) run with no device, and
the other fifteen show their reason instead of failing as `params_invalid`.
`Ctrl+K` toggles, arrows move, `Enter` runs, `Esc` closes; `ModalSurface` traps
focus and restores the trigger element, and the palette's `data-autofocus` search
box is its initial target.

Every entry runs through the same seam: `domain/command-catalog.ts` holds the id,
`stores` call `diagnosticsRunOperation` (`ipc/client.ts`), and the backend
`diagnostics_run_operation` command dispatches into `core/operations.rs` §4.12. A
row renders `OperationOutput.summary`; `lines` are already in the terminal,
because the operation published them through the log ring before it answered,
and the drawer is revealed on its **System** tab before the call so a selected
session tab cannot hide that output.

Ordering is part of the contract. `layoutCommands(query)` returns both the
rendered sections and the flat row order, and the keyboard indexes the flat
order, so `↑`/`↓` always move top to bottom in DOM order even when a query
matches rows in several groups — indexing the rank order makes the highlight
jump. Rows are not tab stops (`tabindex="-1"`), so Tab never leaves the search
box, and the keydown handler sits on the palette root rather than on the input.
The trap's own rule lives in `domain/focus-trap.ts`: the DOM query excludes
`tabindex="-1"`, the tab-stop list re-checks `tabIndex >= 0`, and a one-stop
modal wraps both Tab and Shift+Tab onto that stop instead of falling through to
the browser's own order.
A navigation row closes the palette and waits a tick **before** it dispatches, so
the closing `ModalSurface` restores focus to the real trigger and the dialog that
opens next records that element instead of the palette's input.

### 7.6 Terminal drawer behaviour

One tab per session plus a System tab. Each tab shows level and stream badges,
auto-follows the tail until the user scrolls up, and caps rendering at 1,000
lines (backend ring keeps 2,000 per session). Filtering is level + stream +
keyword, with two opt-ins in `domain/log-filter.ts`: a `.*` toggle that reads the
keyword and an **exclude** box as case-insensitive regular expressions, and the
exclusion itself, which hides a match instead of requiring one. An invalid
pattern is reported by `filterPatternError` and badged on its own field; the
filter treats it as no restriction, so the error stays visible instead of the
tab emptying or a render throwing. When `diagnostics_classify` returns
a finding for the newest error, `ErrorRecoveryBar` shows the cause and the
recovery action instead of a raw stack. Copy operates on the visible rows; a
line that named a script line gets an `L42` pill that jumps the editor there, and
a line carrying base64 gets a `Hex (n B)` toggle that renders
`formatHexdump`'s classic 16-byte rows. **Export log** is not the visible
selection: it calls `session_export_logs` for the active session, which writes
the complete output the retained ring cannot hold and announces its path, line
count, and size.

Below the canvas, `SessionReplBar` is the live-script console. It only renders
for a running session on the bridge runner — the CLI runner owns a child process,
not a live script object — and lists the script's `rpc.exports` as chips that
prefill `rpc.<method>()`. One input reads `rpc.<method>(...)` as a call in either
mode, `method [jsonArg, …]` as a call in RPC mode, and everything else as an
eval; parsing is pure in `domain/repl-input.ts`. Enter runs, ↑/↓ walk the last 50
entries, and the last answer is a dismissible strip because a failed call is a
console outcome, not a session failure.

Three rules keep the region honest:

- **One sequence is one line.** `domain/log-filter.ts` owns the merge, the cap,
the filter, and the copy text, so the store's incremental append and the drawer's
snapshot render cannot disagree. The merge deduplicates both inputs through one
`Map` and one sort, so a 2,000-line history is O(N log N). Selecting a tab
hydrates `session_logs` once; a line that arrived live in the meantime is
replaced, never shown twice, and a fetch that resolves after the tab was
dismissed, cleared, or torn down is dropped.
- **Follow is one switch.** The filter bar's toggle and the reader's scroll
gesture write the same flag in `TerminalDrawer`; the decision lives in
`domain/follow-tail.ts` and requires `scrollTop` to actually move up, so a burst
that grows the content is not mistaken for a reader gesture. A fresh mount (a
collapsed drawer being expanded) lands at the tail when follow is on.
- **A recovery button is a store action.** `ErrorRecoveryBar` renders the newest
finding — from `app:log`, or `diagnostics_classify` over a session's stderr and
error lines, which is where Frida reports the signatures the classifier knows
(`SessionInfo.error` is only the CLI's exit sentence) — and dispatches it through
`lib/errors.ts`. `stores/recovery.ts` registers only the capabilities the
workbench has, and a handler that runs a store action inspects its outcome or
its store's error, so an unregistered kind is reported as unavailable and a
failed store call is reported as a failed recovery instead of "done".

### 7.7 Script panel: the hub and the local library

`components/scripts/ScriptList.vue` is one compact tabbed panel — **Local** and
**Hub** — rather than two views, because both answer the same question ("which
script do I open?") and a user moves between them in one click. The tab, the
query, the tag chip, the favourites toggle, and the metadata dialog's visibility
are component state; every command and every reported outcome is a store action.

The frame and the Local surface are two files split at the region seam, not at a
helper: `ScriptList.vue` keeps the tab switcher, the one search bar both tabs
share together with the counts that read the lists it filters, the `reconcileTag`
watch, the error strip, the hub groups, the CodeShare entry, and the metadata
dialog; `ScriptLocalPanel.vue` owns the Local tab end to end — Save current, the
starred-only toggle, the inline import form, the tag chips, and the row actions.
The parent passes the already-filtered `rows` and the library-wide `tags` and
takes back `update:selectedTag`, `update:favoritesOnly`, and `edit-meta`, so the
selected tag has exactly one owner (the watcher that repairs it) and the panel
never sees the query, which it must not, because the query is shared with the
Hub tab.

- **Pure rules in `domain/script-catalog.ts`.** `filterScripts` matches name,
description, and tags case-insensitively and filters by one tag and the
favourites flag; `filterTemplates` does the same for the catalog;
`groupTemplatesByCategory` keeps catalog order and renders a blank category as
`Other` instead of dropping the row; `normalizeTags` trims, strips `#`, dedupes
case-insensitively, and caps at `MAX_TAGS` (12), mirroring `storage::MAX_TAGS`,
and `parseTags`/`formatTags` are the one conversion between that rule and the
dialog's free-form field. `reconcileTag` retires a tag selection whose last
script was deleted or re-tagged: the chip bar hides itself when no tag is left,
so a stale selection would otherwise trap the list behind a filter with no
control to clear it. No Vue import and no IPC import, so the ranking is
unit-tested without a DOM.
- **A template is a starting point, not a record.** `openHubTemplate` loads the
source with `editorScriptId === null`, so Save current creates a local copy and
an edit can never write back into the compiled-in catalog. The catalog itself is
read once and cached (`loadHubTemplates`), because it is compiled-in data that
cannot change while the window is open.
- **Metadata survives an edit.** `script_local_save` replaces the whole record,
so `saveCurrentScript` starts from the stored record and overlays only the name
and the source: the star, the tags, the description, and the origin survive an
ordinary edit. `toggleScriptFavorite` and `saveScriptMetadata` work the same way
in reverse — they submit the stored source with the one field they change — so
starring a script never writes an unsaved editor buffer to disk, and a rename
reaches the editor's document name so the next save cannot reintroduce the old
one. A source that no record holds yet still saves with the empty metadata a
create writes. A failed write keeps the dialog open and renders the store's
message inside it (`ScriptMetaDialog`), so a refused save is never hidden behind
the dialog's own scrim.
- **CodeShare is review-first.** `nav-open-codeshare`, the scripts panel's
  launcher, and a `review_script` recovery action all open the same dialog
  (`stores/codeshare.ts`). A card or a pasted `author/project-slug` reference
  (`domain/codeshare.ts#normalizeReference`, the same rule the backend applies)
  fetches the source, its SHA-256 digest, and the stored trust state; only
  `FingerprintReview`'s **Trust & Load** / **Trust & Save** call
  `codeshare_trust` and then write the editor or `script_local_save`, and the
  store refuses either action without a fetched project or after a failed trust
  write. A saved record carries `origin: "codeshare:<reference>"`. `new` and
  `changed` both require a fresh read, and `changed` renders a dedicated warning
  callout because the earlier review no longer applies. A cached page or source
  keeps the backend's warning and cache timestamp and is surfaced beside the
  list and the source, never silently. Opening the dialog always lists a page, so
  a transient outage is retried by the next open instead of being remembered, and
  `openCodeShare` returns the outcome of *that* call — which is what keeps a
  `review_script` recovery from re-throwing an unrelated earlier failure. Every
  async seam (list, project fetch, trust write, save) carries a generation
  counter, bumped whenever the screen is replaced or dismissed: a response that
  lands after another project opened, another search started, or the dialog
  closed is discarded whole, so a late answer can neither repopulate the list,
  resurrect a dismissed review, clear a newer spinner, nor reach the editor.
- **Import is a read, not a save.** `importLocalScript` calls `script_import`,
which enforces the 2 MiB cap, the UTF-8 check, and the regular-file check before
the text reaches the webview (§6.2). The document loads with no id, and Save
current is what puts it in the library. The panel collects the path in one field
rather than adding a dialog plugin across the seam.

---

### 7.8 Run profiles

A profile is one saved configuration and the unit of one-click re-execution
([`GLOSSARY.md`](GLOSSARY.md)). `stores/profiles.ts` owns the records and the
last-run pointer; `stores/run.ts` owns loading one, because loading changes the
run context rather than the list.

- **Hydration is part of boot and cannot block it.** `initWorkbench()` starts
  `hydrateProfiles()` beside the `get_app_info` handshake, so `profileLastRun` is
  ready before the first click. A failed `profile_list` keeps the previous list,
  leaves its error on screen, and stops the hydration there: adopting a
  `profile_last` record afterwards would clear the very message that explains the
  empty list. The call never rejects, so an unreadable `profiles.json` cannot keep
  the workbench from painting.
- **A profile is restored schema-first.** `applyProfile()` loads the document,
  forgets the previous document's `@frida-gui` schema, parses the profile's own
  source, and only then reconciles `profile.variables` against that schema. Values
  are strings in `profiles.json` and types in `session_start`, so the parse is what
  turns `"32"` into a number and `"true"` into a boolean; restoring against the
  previous schema would drop every key it did not declare or coerce them through
  the wrong declaration. Starting from a fresh parse also means a parameter the two
  scripts share cannot inherit the value typed for the other one. The parse is
  explicit rather than debounced, and the panel's own watcher cannot cancel it
  (§7.4), so a one-click run never aborts with "still being parsed".
- **The server path travels with the profile, and stays with its device.**
  `profile.serverPath` seeds `activeServerPath` as `{ serial, path }`, keyed on the
  serial selected at load, which `preflightContext()` — and therefore the report
  cache and a save — falls back to until the device store answers with its own
  path; the live answer always wins. The seed is scoped, so another selected
  device makes `serverPath()` `null` even though a device switch cannot run the
  run store's cleanup. Only the run store's own context changes
  (`setTargetKind`, `setRunMode` normalising a target, a profile delete,
  `forgetRun()`) clear it outright, and re-selecting the profile's device makes it
  apply again, because it is a fact about that serial.
- **Update and Save as new are two intents.** `saveCurrentProfile(name)` keeps the
  loaded profile's id and replaces it in place; `saveCurrentProfile(name, { asNew:
  true })` omits it, so the backend mints a distinct profile and the loaded one is
  untouched. `SaveProfileDialog` offers both, and only while a profile is loaded,
  beside the saved-variable count and the server path it would pre-flight against.
- **Run last is one action with three entry points.** The header button, the
  profile menu's first row, and `nav-run-last-profile` all call
  `runLastProfile()` → `runProfile()` → `applyProfile()` + `inject()`. The
  pre-flight gate, the blocked dialog, and the terminal line are the ones any
  other Inject uses, so no entry point re-implements them; the palette row is
  device-free because the profile names the device it ran on.
- **Extra CLI flags are part of a run, and part of a profile.** `stores/run.ts`
  keeps the one-line field (`runExtraArgsRaw`) and derives the argument array
  (`runExtraArgs`) through `domain/extra-args.ts`, whose tokenizer and formatter
  round-trip: a quoted path with a space is one argument on the wire and one
  quoted token in the field. `sessionRequest()` sends the array only when it is
  non-empty, `saveCurrentProfile()` always sends it (an update clears flags the
  profile no longer uses), and `applyProfile()` restores it, so a profile
  reproduces its flags as well as its target. `RunExtraArgsPopover` shows the
  parsed tokens back to the user, because a silently re-split flag is exactly the
  bug the preview prevents.
- **Re-inject and re-inject code are two intents.** `reinject()` asks the engine
  to replay the original start request behind the pre-flight gate;
  `reinjectCurrentCode()` restarts the current session with the editor's source,
  name, values, and flags as overrides, and falls back to `inject()` when nothing
  is running here. The header's second button and `Ctrl/Cmd+Shift+↵` both call the
  latter, and both adopt the new session id the engine mints.

### 7.9 Settings, toolchain switching, and the bundle

The Settings dialog is six tabs over state that already lives elsewhere:
**General** (language, theme, the pre-inject gate), **Toolchain**, **Server cache**
(with the USB or remote connection that reaches it), **MCP**, **Diagnostics**, and
**About**. It owns no preference: every write goes through a store action, and
every read comes from the snapshot the backend produced.

- **The MCP tab is one status, three actions, and one generated snippet.**
  `stores/mcp.ts` keeps the single `McpStatus` all four MCP commands answer with,
  so the badge, the port, and the snippet cannot describe different listeners. A
  save goes through `updateSettings({ mcp })`, which merges onto the document (a
  port change never clears the token), and the store restarts the listener only
  when a running one's port actually moved — `settings_save` already applies an
  auth change live. The drafts live in the form child and are seeded once, so a
  save cannot overwrite what the user is typing; the snippet comes from pure
  `domain/mcp-config.ts`.

- **Progress is a pure fold.** `runtime:progress` is a stream, not a document, so
  `domain/runtime-progress.ts` folds it into one job per `jobId`: phase, stage,
  formatted bytes, a monotonic percent, and `active`/`done`/`failed`. The
  envelope `seq` orders events (a replayed one is dropped), the pipeline only
  moves forward (`resolve → download → verify → install`), bytes and percent
  never decrease, and `done` is 100. History is bounded at twelve jobs, evicting
  the oldest *settled* one first so a running download is never pushed out by a
  newer one that just started. `stores/workbench.ts#onProgress` calls
  `toolchain.recordRuntimeProgress` beside the terminal line, so one subscription
  serves both regions.
- **Two explicit installs, no implicit download.** `toolchain_set_override` pins
  or clears one tool and persists the pin itself — the panel never sends a second
  `settings_save` for it. Only `adb` and `frida` can be pinned: `Tool::parse`
  refuses `frida-ps`, which resolves beside the CLI, so the panel renders no pin
  and no reset for it, and `workspace.canOverride` is the one predicate the panel,
  the sync, and the recovery handler share. The two downloads refuse to start
  without what they need: `toolchain_prepare` requires an archive URL *and* a
  SHA-256 (the backend fails closed without the digest), and `server_ensure`
  fetches exactly one device ABI, re-verifying the cached binary on a hit
  (`§5.3`). Both buttons are disabled until their required fields exist, so a
  click cannot end in a `checksum_mismatch`.
- **The override lives in two stores, and both are updated.** The pin is written
  to `settings.json` by `toolchain_set_override`, but that document is owned by
  `stores/workspace.ts`. A successful pin is therefore handed to
  `workspace.syncToolOverride`, which patches `settings.toolchain` in memory
  without scheduling a write of its own — the file already has it. Without that
  sync the document would keep the previous overrides and the next unrelated
  `settings_save` (a theme click, a drawer drag) would send them back and delete
  the pin. Clearing deletes the field, because the Rust side serialises an absent
  override by skipping the key. If the pin lands while a save is already in
  flight, the generation guard refuses that stale answer and one corrective write
  carries the merged document, so the pin wins on disk too. `reset_override`
  delegates to the same store action, and a target the backend cannot pin
  (`frida-ps`) re-probes the ladder instead of sending a request that can only be
  refused.
- **A refused preference shows what survived.** `workspace.updateSettings`
  whitelists the patch before it is staged: an empty proxy or mirror is "unset",
  and a value that cannot be a URL is rejected with `params_invalid` so nothing
  reaches `settings.json`. When the backend still refuses one (an unusable
  proxy, an unwritable file), the document is re-read and the fields render the
  rolled-back values instead of the value the backend rejected.
- **The connection is one saved block.** `ConnectionSettingsPanel` sits at the
  top of the Server cache tab, because that is where a reachable server is
  configured. USB (a serial through `adb -D`), remote (`-H <host>` plus
  `--token`), and Gadget (`-H <host>` to a `frida-gadget` embedded in the app) are
  three states of `settings.connection`, and the panel writes the block whole
  through `updateSettings({ connection })`: a half-updated endpoint would be an
  address the user never typed, and a remote mode with no host is refused before
  it is staged. `stores/workspace.ts` normalises the block on read, so a document
  without one — an older `settings.json`, a test fixture — is USB, and
  `isRemoteConnection` requires *both* the mode and a non-empty host in remote
  mode, which is exactly when `ConnectionSettings::resolve` puts a request on the
  network; Gadget mode is the exception, because a blank host is the loopback
  endpoint (`DEFAULT_GADGET_HOST`) the boundary would default it to anyway. While
  either is true, `stores/device.ts` refreshes apps, processes, and server status
  with a blank serial (the backend answers from `frida-ps`), `stores/run.ts`
  builds a pre-flight context and a session request with no USB device, and the
  sidebar's remote badge re-probes the endpoint without a selection to gate on.
  Gadget mode is attach-only, so `stores/run.ts` refuses Spawn there and
  `applyGadgetTarget` fills the endpoint's one target (`Gadget`, by name), which
  is what the panel's one-click button calls. The token travels in the saved block
  and never in a request the UI composes: the backend inherits it for the host it
  belongs to. A USB iPhone needs no mode of its own: `device_list` reports
  `platform: "ios"`, so the switcher disables the `adb`-only server actions and
  the pre-flight context carries the platform the probe needs.
- **The About tab is the only place that checks for updates.**
  `stores/updater.ts` owns the check, the install, and the refusal.
  `update_install` is sent the five fields the check reported — never "the newest
  release" — so a release published between the click and the call cannot swap the
  installer. Installer progress is the same `runtime:progress` book, filtered to
  the `app-update` job, so the panel adds no second listener. Release notes are
  third-party Markdown and render as plain, pre-wrapped text (never `v-html`), and
  every link goes through `app_open_url`, because a webview that navigates itself
  away from the workbench is the problem that command exists to prevent. The
  identity above them comes from the `get_app_info` handshake, so the version on
  screen is the one the binary reports.
- **The export says how much it redacted.** `stores/diagnostics.ts` owns the
  destination and the outcome; `diagnostics_bundle` composes the archive from the
  shared log ring, so the frontend never sends log text and never performs a
  second redaction pass. The panel reports the redaction count beside the file
  size, because that count is the reason to trust the archive.
- **Logging is a saved block with its own Save.** `LoggingSettingsSection` sits in
  General and edits a draft, because a half-typed directory is not a place to
  write logs; only its button writes, through
  `workspace.updateLoggingSettings()`, which trims the directory and clamps
  `maxFileMb` to `1..=500` before staging the block whole. The draft is re-seeded
  whenever the persisted block changes, so a refused save shows the values that
  survived instead of the ones the backend rejected. `workspace.workspaceLogging`
  normalises a document without the block to `off`, which is the same default the
  Rust side applies on read.
- **All nine recovery handlers exist.** `open_settings` opens the dialog on the
  tab `domain/settings-tabs.ts#settingsTabForTarget` derives from the action's
  subject: the backend names a tool (`adb`, `frida`, `frida-ps`), never a tab, so
  a tool target maps to **Toolchain** and anything else falls back to General.
  `fetch_server` lands on the Server cache, which is where an ABI and a digest are
  collected. `recovery.test.ts` dispatches every `RecoveryKind` and fails on an
  `unhandled` gap, so a capability cannot silently disappear from the bar.

---

## 8. Architecture decisions

### ADR-001 — Tauri 2 instead of Wails

**Decision.** Build the 2.0 desktop shell on Tauri 2 with a Rust core and a
system WebView.

**Why.** v1.0.9 ships a 418 MB portable Python runtime plus a Wails/Go bridge.
Tauri produces a small executable, uses the OS WebView instead of bundling
Chromium, and gives a typed, serialisable boundary between UI and core. Rust
makes process, path, and error handling explicit, which is exactly where the v1
bugs lived (console windows, orphaned children, unbounded stream reads). The
Tauri 2 plugin set covers dialogs, opener, and updater without a custom bridge.

**Costs.** WebView2 must exist on old Windows 10 machines; Rust raises the
contribution bar; every DTO must be declared twice (Rust and TypeScript).
Mitigations: Windows-first support with a WebView2 bootstrapper in the installer,
DTO mirrors checked in the same commit, and commands kept thin so most tests live
in Rust where no webview is needed.

**Rejected.** Staying on Wails keeps Go and the Python payload; Electron wins on
uniformity but loses the size and memory goals by an order of magnitude.

### ADR-002 — Dual-Mode Elastic Toolchain instead of a bundled Python runtime

**Decision.** Resolve `adb` and `frida` from the host first, with an optional
managed directory and an on-demand single-ABI server cache.

**Why.** Most users already have a working Frida install, often pinned by their
own environment. Bundling duplicates it, freezes the version, and dominates the
installer. System-first removes the download entirely for prepared hosts;
managed mode remains available for offline or version-locked setups. Fetching one
ABI instead of four removes three unused executables from every install.

**Costs.** Host variance: a broken PATH, a stale venv, or a mismatched server.
Mitigations: visible provenance in the snapshot, hard failure for invalid
explicit overrides, exact version comparison in preflight, and one-click repair.

**Rejected.** Bundling a Python runtime (size, version lock); requiring a global
`pip install frida-tools` (excludes non-Python users and CI images).

### ADR-003 — CodeMirror 6 instead of Monaco

**Decision.** Use CodeMirror 6 for the script editor.

**Why.** Monaco is roughly 11 MB of assets before any language feature and brings
a worker-based language service this product does not need. CodeMirror 6 provides
JavaScript editing, search, linting, and a small extension surface for Frida
snippets and `@frida-gui` diagnostics at a fraction of the size, and its theme is
plain CSS variables, matching the token system. Lazy loading keeps it off the
first-paint path.

**Costs.** Fewer out-of-the-box IDE features (no built-in multi-file project
model, no TypeScript service). Mitigations: explicit find/replace keymap, a
snippet completion source generated from `script_hub`, and lint diagnostics
produced by `script_parse` rather than a full language server.

**Rejected.** Monaco (size, worker complexity); a plain `<textarea>` (no
highlighting, search, or extension seam).

---

## 9. Migration roadmap

M0–M4 are complete. The legacy Go/Wails code stayed in the tree and remained
buildable through M2 so v1.0.9 could still be released from a tag; that tree was
deleted in M3. M4 closed the release work: two Windows x64 artifacts from one
build, a bilingual README pair, and `.github/release-notes/v2.0.0.md`. The next
tag is `v2.0.0`.

| Milestone | Scope                                                                                                                                                                                  | Exit criteria                                                                                                                               |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| **M0**    | These docs; Git hygiene (no `dist/`, no binaries); Tauri 2 skeleton in `src-tauri/`; Tailwind v4 tokens; CodeMirror placeholder; four-file version check; minimal CI.                  | `cargo check`, frontend type-check + build, and the version gate pass; `.gitignore` blocks every build artifact; docs link-check clean.     |
| **M1**    | All eleven Rust modules with unit tests; IPC commands and the four events wired; no UI redesign yet.                                                                                   | `cargo test` and `cargo clippy --all-targets -- -D warnings` green; every command maps to a module; no `cfg!(windows)` outside `platform/`. |
| **M2**    | Three-region workbench; tokens; CodeMirror editor; parameter bar; command palette; terminal drawer; preflight dialog.                                                                  | No component over 500 lines; no colour literal outside `tokens.css`; v1.0.9 injection, stop, reinject, and log flows usable end to end.     |
| **M3**    | Script Hub aligned to Frida 16/17; Profiles one-click run; local scripts and CodeShare review/trust; settings and toolchain switching; **retire Go/Wails**.                            | Parity checklist signed against v1.0.9; full Rust + frontend suite green; legacy files deleted only after parity.                           |
| **M4**    | CI/release on Tauri (clippy, test, frontend build, Windows NSIS + portable, SHA256SUMS); bilingual README; `v2.0.0` release notes; polish.                                             | Tagged release installs on clean Windows 10/11; installer < 15 MB; CI green on `main`; no binary or secret in Git history for the tag.      |

### Legacy retirement (M3, complete)

The Go/Wails tree was deleted in one atomic commit after the parity checklist
passed: `main.go`, `app.go`, `app_preflight.go`, `app_preflight_test.go`,
`app_profiles.go`, `app_diagnostics.go`, `go.mod`, `go.sum`, `wails.json`,
`internal/`, `cmd/`, `build/`, and the Wails/Python-bundle helpers
(`tools/build-installer.ps1`, `tools/prepare-frida-bundle.ps1`,
`tools/runtime/launcher.py`, `tools/README.txt`, `tools/frida-server/`,
`tools/frida/`, `tools/platform-tools/`). `tools/check-version.ps1` is the only
surviving `tools/` entry. No `.go` file, Go module, Wails manifest, tracked
`frontend/dist/`, or tracked `frontend/wailsjs/` remains in `git ls-files`.

Parity means every v1.0.9 capability listed in the project north star is
reachable in 2.0 with equal or better behaviour: device discovery, app/process
lists, server push/start/stop, seven preflight checks with repair, concurrent
sessions with bounded output and reinjection, `@frida-gui` forms, profiles,
error classification and redacted bundles, CodeShare review/trust, and the script
hub. The sign-off ran the v1.0.9 Go suite green before deletion, then the full
2.0 gates below; the `v1.0.9` tag and its release notes stay as the historical
record.

### Release polish (M4, complete)

Four changes closed the milestone:

- `ScriptLocalPanel.vue` was split out of `ScriptList.vue`, so the sidebar's
  script region keeps each file under the 400-line target. The largest component
  in `frontend/src` is 347 lines and `App.vue` is a shell.
- `CodeShareDialog` keeps its query state in step with the inspected script: a
  stale inspect no longer leaves the dialog loading, and an edited source drops
  the previous trust decision.
- Script Hub templates retain their `Interceptor` replacement handles and guard
  empty crypto buffers, so a repeated patch or an empty `Cipher` update cannot
  throw from the template itself.
- The release workflow produces both Windows x64 artifacts from one build,
  gates each below 15 MB, writes the two-entry `SHA256SUMS`, and expands
  `{{SHA256_NSIS}}` and `{{SHA256_PORTABLE}}` from
  `.github/release-notes/v2.0.0.md`.

The measured footprint of that build, on a local Windows x64 machine, is
`frida-gui-helper.exe` at 5,757,952 bytes (5.49 MB) with `frontend/dist` at
825,430 bytes across four files. The lazily loaded editor is the largest chunk at
497,014 bytes raw and 166.96 KB gzip; the initial JS is 90.66 KB gzip. The NSIS
installer and the portable ZIP are the only artifacts with a 15 MB ceiling, and
the executable leaves roughly 9 MB of headroom for the installer wrapper.

### Success measures

| Measure                             | Target                                 | At `v2.0.0`                                          |
| ----------------------------------- | -------------------------------------- | ---------------------------------------------------- |
| Windows installer                   | < 15 MB                                | gated in `release.yml`; both artifacts fail at 15 MB |
| Frontend dist, all chunks           | < 1.5 MB, no chunk near Monaco's 11 MB | 825,430 bytes; largest chunk 497,014 bytes           |
| Initial JS (gzip, editor excluded)  | < 250 KB                               | 90.66 KB gzip                                        |
| Editor chunk (gzip, lazy)           | < 350 KB                               | 166.96 KB gzip                                       |
| Cold start to interactive shell     | < 1.5 s on a clean Windows 11 machine  | not instrumented yet                                 |
| Idle memory, one device, no session | < 150 MB                               | not instrumented yet                                 |
| UI component size                   | ≤400 lines target, 500 hard ceiling    | largest component 347 lines; `App.vue` is a shell    |

---

## 10. Quality gates

Run from the repository root. Every gate below is current; the Go baseline was
removed with the legacy tree in M3.

```powershell
# Version SSOT across VERSION, frontend/package.json, tauri.conf.json, Cargo.toml
# (-SelfTest exercises the gate itself; the retired wails.json is skipped)
pwsh tools/check-version.ps1 -SelfTest
pwsh tools/check-version.ps1

# Frontend unit tests, type-check, and production build
npm --prefix frontend test
npm --prefix frontend run build

# Rust format, lint, tests
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
```

Test strategy follows the interfaces: `toolchain` runs against a fake `Platform`
with controlled PATH fixtures and a scripted version probe, and artifact tests
use `FakeHttpTransport` so no test touches the network; `frida` runs against a
stub CLI that emits scripted streams, with the bounded reader tested directly;
`storage` runs against temp directories including truncated and corrupt files;
`codeshare` uses an injected transport so no test touches the network;
`adb` runs against a scripted `CommandExecutor` seam (no phone, and no host
`adb`), and `preflight` composes that seam with fake toolchain bindings.
`commands` is covered by a small integration test per group, not by duplicating
core assertions.

### Release pipeline and size budgets

`.github/workflows/ci.yml` runs the primary gate on `windows-latest` (version
SSOT, frontend audit/test/build, the 1.5 MB `frontend/dist` budget, then Rust
fmt/clippy/test) plus a `unix-check` job on `ubuntu-latest` that installs the
Tauri 2 Linux dependencies and runs `cargo check --all-targets`, so
`platform/unix.rs` cannot rot unnoticed.

`.github/workflows/release.yml` repeats every gate, then ships two Windows x64
artifacts from one build: the NSIS installer and a portable ZIP holding
`Frida-GUI-Helper.exe` with `LICENSE`, `README.md`, and `README-CN.md`. Both are
hard-gated below 15 MB, checksummed into a two-entry `SHA256SUMS`
(`<hash> *<filename>`), and published to the workflow run and the tag release.
Release-notes templates live in `.github/release-notes/` as `v<version>.md`;
the workflow expands `{{SHA256_NSIS}}` and `{{SHA256_PORTABLE}}`, and the legacy
`{{SHA256}}` placeholder still resolves, to the NSIS digest. `v2.0.0.md` is the
current template and the one the `v2.0.0` tag publishes.

The frontend budget is a CI gate, not a convention: `frontend/dist` is embedded
in the executable, so a Monaco-sized chunk would surface in the installer first.
`src-tauri/Cargo.toml` carries a `[profile.release]` table (`codegen-units = 1`,
`lto = true`, `opt-level = "s"`, `panic = "abort"`, `strip = true`) that keeps
the generated executable in single-digit megabytes.

---

## 11. Risks and open questions

- **WebView2 on managed Windows 10 images.** The installer must bootstrap it or
  fail with a clear message; otherwise the size win becomes a support burden.
- **Corporate proxies and mirrors.** The server cache must honour system proxy
  settings and a user-supplied mirror; TLS errors need the same actionable
  treatment as missing artifacts.
- **Frida API drift.** Frida 17 removed long-deprecated APIs; the script hub is
  versioned data and must declare the API generation it targets.
- **CodeShare availability and terms.** Fetches are cached, size-capped, and
  review-first; an outage degrades to cached content and local scripts.
- **No dual maintenance after M3.** A v1.0.9 regression can no longer be fixed
  in Go; the fix lands in the Rust port or in the `v1.0.9` maintenance tag. A
  bug report that names a deleted Go file is traced through the
  Legacy → 2.0 map above.
