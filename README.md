# Frida GUI Helper

English | [中文](README-CN.md)

A Windows-first desktop workbench for Frida on rooted Android devices. Version
2.0 is built on Tauri 2 with a Rust core and a Vue 3 + TypeScript + Tailwind v4 +
CodeMirror 6 frontend, so device discovery, `frida-server` management, process
selection, script injection, and live logs all live in one screen instead of a
row of tabs.

> Use this tool only on devices and applications you own or are explicitly
> authorized to test.

## Features

- Android device discovery over USB or Wi-Fi, with Root, ABI, SELinux, and
  `frida-server` status.
- App and process lists with Attach and Spawn actions.
- One-click `frida-server` push, start, restart, and stop, with an exact
  desktop/device version comparison.
- **System-first toolchain.** `adb` and `frida` resolve from `PATH`, an active
  venv, conda, pipx, or a custom override. A prepared host downloads nothing.
- Optional managed mode for offline or version-locked setups: one verified
  single-ABI `frida-server` artifact per connected device, SHA-256 checked, with
  a custom mirror or proxy. No bundled Python and no four-ABI payload.
- Seven pre-injection checks with one-click repair. They run when you ask by
  default, with an optional persisted switch to run before every injection.
- Concurrent, isolated sessions: bounded stdout/stderr buffers, exit code, exit
  reason, and duration per session, plus reinjection and process-tree
  termination.
- `@frida-gui` metadata declares typed parameters; the UI generates a form and
  renders values as safe JavaScript literals, never `eval`.
- Run Profiles persist the device, target, Attach/Spawn mode, script snapshot,
  parameters, and server path, with one-click run-last.
- Error classifier covering the common Frida failures with actionable recovery
  entries, and a redacted diagnostics bundle for support.
- CodeShare scripts are reviewed in the editor first and trusted by SHA-256
  source fingerprint only when you run them.
- Built-in Script Hub aligned to the modern Frida 16/17 API, including
  `hookNowOrOnLoad`, DEX dump, SSL pinning, and native trace/patch templates.
- `Ctrl+K` command palette for the eighteen diagnostics and maintenance actions,
  a resizable terminal drawer with per-session tabs and filters, and Dark
  (default) / Light / System themes.

## Built-in Script Templates

Diagnostics and info:

- Connection probe
- Java runtime probe
- Loaded class enumeration
- Intent monitor

Java:

- Java method hook
- Runtime Java class creation with `Java.registerClass`

Native:

- Deferred native hook with `hookNowOrOnLoad`
- Memory scanning and patching with `Memory.scan`
- DEX memory scan and dump
- Native calls and RPC with `NativeFunction` and `rpc.exports`

Trace and patch:

- Native execution tracing with `Stalker`
- Native replacement with `Interceptor.replace` and `Arm64Writer`

Security:

- Crypto monitor for JCA `Cipher` and `MessageDigest`
- SSL pinning bypass covering Conscrypt, OkHttp, and `SSLContext.init`

That is the full catalog of fourteen curated templates. Every template is
editable before injection. Common advanced-template values are exposed as
generated form fields; raw patch bytes and similar values stay in the editor.

Custom scripts can declare the same form metadata. Do not add extra quotes
around a placeholder: values are rendered as safe JavaScript literals.

```javascript
/*
@frida-gui
{"name":"Module probe","parameters":[{"name":"moduleName","label":"Module","type":"string","required":true,"default":"libfoo.so"}]}
*/
const moduleName = {{moduleName}};
```

## Requirements

- Windows 10 or 11 x64 with WebView2 (present on current builds; the installer
  bootstraps it when missing)
- Node.js 22.12+ and Rust 1.77+ only when building from source
- An Android device connected over USB with USB debugging enabled
- A rooted device for `frida-server` workflows
- Matching desktop Frida CLI and Android `frida-server` versions

## Quick Start

1. Download `Frida-GUI-Helper-v*-windows-x64-setup.exe` (installer) or
   `Frida-GUI-Helper-v*-windows-x64-portable.zip` (unpack and run) from Releases,
   and verify it against `SHA256SUMS`.
2. Start Frida GUI Helper and select the device in the sidebar.
3. Open the toolchain status strip. If `adb` or `frida` is missing, set an
   override in Settings, or fetch the single ABI artifact for this device.
4. Run Pre-flight and repair anything it reports.
5. Push and start `frida-server`.
6. Pick a process or app, choose Attach or Spawn, then inject.
7. Save the setup as a Profile to rerun it in one click.

## Toolchain Resolution

`adb` and `frida` are resolved in this order:

1. A custom override saved in settings. An invalid override fails hard; it never
   falls through.
2. The system `PATH`.
3. The active Python virtual environment (`VIRTUAL_ENV`).
4. The active conda environment (`CONDA_PREFIX`).
5. The pipx binary directories (`PIPX_HOME`, `PIPX_BIN_DIR`, then the per-user
   pipx directory).
6. The optional managed directory, only when that mode is opted in or a managed
   directory is configured.
7. Nothing found: a typed `toolchain_missing` error names the tool, the probes
   attempted, and a recovery action.

Managed mode is opt-in. It keeps its own directory, verifies every artifact
against a SHA-256 digest, and fails closed when no digest is supplied. A
`frida-server` artifact is cached per ABI under the application cache directory,
never inside the repository.

## Development

Prerequisites: Node.js 22.12+, Rust 1.77+ with `clippy` and `rustfmt`, the
[Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/) for Windows,
and NSIS for the installer bundle.

```powershell
# Frontend dependencies
npm --prefix frontend ci

# Frontend unit tests, type-check, production build
npm --prefix frontend test
npm --prefix frontend run build

# Rust format, lint, tests
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

# Version SSOT: VERSION, package.json, tauri.conf.json, Cargo.toml
pwsh tools/check-version.ps1 -SelfTest
pwsh tools/check-version.ps1
```

Run the workbench in development mode:

```powershell
cargo install tauri-cli --version "^2" --locked
cd src-tauri
cargo tauri dev
```

Build the Windows installer:

```powershell
cd src-tauri
cargo tauri build --bundles nsis
```

The artifact is written to
`src-tauri/target/release/bundle/nsis/Frida GUI Helper_<version>_x64-setup.exe`.
CI and the release workflow run the same frontend, Rust, and version gates; the
release publishes the installer, a portable ZIP, and a two-entry `SHA256SUMS`
covering both.

## Troubleshooting

If Spawn or Attach fails, verify the Frida base chain first:

1. Toolchain status: confirm whether `adb` and `frida` come from an override, a
   Python environment, or `PATH`.
2. Server check: confirm the `frida-server` process exists.
3. Server identity: confirm it runs as `root`.
4. Server version: confirm it matches the desktop Frida CLI exactly.
5. Official smoke test: confirm `frida-ps -U` works.

If `frida-ps -U` fails, script injection will also fail. Install the same Frida
release on the desktop and the device, then retry.

## Security Notes

- Do not commit private keys, `.env` files, certificates, Android signing keys,
  or local tool caches.
- Do not commit personal machine paths or user-specific logs.
- Third-party binaries such as platform-tools and Frida releases belong in
  release assets, never in the source repository.
- Diagnostics bundles are redacted before export: serials, usernames, home
  paths, and tokens are removed.

## References

- Frida documentation: https://frida.re/docs/home/
- Android setup: https://frida.re/docs/android/
- JavaScript API: https://frida.re/docs/javascript-api/
- Frida releases: https://github.com/frida/frida/releases
- Tauri 2: https://v2.tauri.app/
- LinuxDo: https://linux.do
- 52pj: https://www.52pojie.cn

## License

MIT License. See [LICENSE](LICENSE).
