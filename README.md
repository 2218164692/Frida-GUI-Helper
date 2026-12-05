# Frida GUI Helper

English | [中文](README-CN.md)

[![Ask DeepWiki](https://img.shields.io/badge/Ask_DeepWiki-007ec6?style=flat&logo=bookstack&logoColor=white)](https://deepwiki.com/2218164692/Frida-GUI-Helper)

A Windows-first desktop workbench for Frida on rooted Android devices. Version
2.0 is built on Tauri 2 with a Rust core and a Vue 3 + TypeScript + Tailwind v4 +
CodeMirror 6 frontend, so device discovery, `frida-server` management, process
selection, script injection, and live logs all live in one screen instead of a
row of tabs.

> Use this tool only on devices and applications you own or are explicitly
> authorized to test.
>
> **Branch note:** Active development lives on the `v2.0` branch (Tauri 2 + Rust + Vue 3). The legacy `v1.0.x` (Go + Wails) line is archived and no longer maintained.

## Features

- **Built-in Frida MCP Server (32 tools, 4 resources, 2 prompts).** Starts automatically on loopback (`http://127.0.0.1:27045/mcp`, Bearer Token auth, Streamable HTTP) so external AI agents (Claude Code, Cursor, Codex, etc.) can inspect devices, run pre-flight checks, manage `frida-server`, inspect APK packers, save/run scripts, call `rpc.exports`, evaluate JS inside live sessions, read filtered/aggregated logs, and collect crash evidence — sharing live state with the desktop UI.
- **Non-REPL structured Python bridge.** Bypasses `frida-tools`'s interactive REPL (`repl.py`) when a sibling Python interpreter with `frida` is present, eliminating Windows cp936 crashes, Chinese mojibake, and 11-line CLI banners while delivering structured `send()` payloads, exact target PIDs, `call_rpc`, and `eval_in_session` (with automatic UTF-8 CLI fallback).
- Android device discovery over USB or Wi-Fi, with Root, ABI, SELinux, and
  `frida-server` status, plus APK packer/anti-debug detection and automatic crash evidence collection.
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

### NixOS / Home Manager

NixOS users can build and run the Linux package with the repository flake:

```bash
nix run github:2218164692/Frida-GUI-Helper
nix develop
nix build
```

The flake also exports `homeManagerModules.default`, which installs the desktop
package and can optionally add `adb`/`fastboot`. See
[`nix/README.md`](nix/README.md) for module options and platform limits.

## Distribution

Every release publishes two Windows x64 artifacts built from the same binary,
plus a two-entry `SHA256SUMS`:

| Artifact       | File                                               | Use                                                                                                                        |
| -------------- | -------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| NSIS installer | `Frida-GUI-Helper-v2.0.0-windows-x64-setup.exe`    | Per-user install with a Start Menu entry; downloads the WebView2 bootstrapper when the runtime is missing.                    |
| Portable ZIP   | `Frida-GUI-Helper-v2.0.0-windows-x64-portable.zip` | Unpack and run `Frida-GUI-Helper.exe`. Nothing is installed; `LICENSE`, `README.md`, and `README-CN.md` ship alongside it.   |

`SHA256SUMS` uses the `sha256sum -c` format (`<lowercase digest> *<file name>`),
so either tool verifies both downloads:

```powershell
# Windows PowerShell: compare the printed digest with the SHA256SUMS line
gc .\SHA256SUMS
get-filehash .\Frida-GUI-Helper-v2.0.0-windows-x64-setup.exe -Algorithm SHA256
```

```bash
# Linux, macOS, or Git Bash in the same folder as the artifacts
sha256sum -c SHA256SUMS
```

Both artifacts are hard-gated below 15 MB in the release workflow; a build that
reaches the ceiling fails instead of shipping.

### Lightweight targets

| Measure                     | Target       | Gate                                      |
| --------------------------- | ------------ | ----------------------------------------- |
| NSIS installer and ZIP      | under 15 MB  | `release.yml`, before the release exists   |
| `frontend/dist`, all chunks | under 1.5 MB | `ci.yml` and `release.yml`                 |
| Initial JS, gzip, no editor | under 250 KB | build review while editing                 |
| No bundled Python or Monaco | zero bytes   | dependency review                          |

The Frida version this release targets is pinned in [FRIDA_VERSION](FRIDA_VERSION)
(`17.16.4`) and repeated in the release notes, so a device server and a desktop
CLI always have one authority to compare against.

## Quick Start

1. Download the NSIS installer or the portable ZIP from Releases and verify it
   against `SHA256SUMS` as shown above.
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

### Local release check

Reproduce the release ceilings locally after `cargo tauri build --bundles nsis`:

```powershell
$ceiling = 15MB
$distBudget = 1572864  # 1.5 MB: frontend/dist is embedded in the executable

$artifacts = @(Get-ChildItem -Path src-tauri/target/release/frida-gui-helper.exe,
  src-tauri/target/release/bundle/nsis/*-setup.exe -ErrorAction SilentlyContinue)
foreach ($file in $artifacts) {
  "{0,-46} {1,10:N2} MB" -f $file.Name, ($file.Length / 1MB)
  if ($file.Length -ge $ceiling) { Write-Error "$($file.Name) reached the 15 MB ceiling" }
}

$dist = (Get-ChildItem frontend/dist -Recurse -File | Measure-Object Length -Sum).Sum
"frontend/dist {0:N0} bytes (budget {1:N0})" -f $dist, $distBudget
```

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
