# AGENTS.md

Repository rules for contributors and coding agents working on Frida GUI Helper.
Read this before changing code. Domain terms: [docs/GLOSSARY.md](docs/GLOSSARY.md).
Module boundaries and IPC contract: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## 1. What this repository is

Frida GUI Helper is a Windows-first desktop workbench for Frida on rooted Android
devices. Version 2.0 is a Tauri 2 + Rust core with a Vue 3 + TypeScript +
Tailwind v4 + CodeMirror 6 frontend, exposing a 41-command IPC contract. The
v1.0.9 Go + Wails code was retired in M3 after the parity sign-off; do not
reintroduce a Go module, a Wails manifest, or a bundled Python runtime.

## 2. Three principles, with numbers

**Lightweight.** The installer stays under 15 MB. No bundled Python, no
four-ABI server bundle, no Monaco. The frontend dist stays under 1.5 MB, the
initial JS under 250 KB gzip excluding the lazily loaded editor. Every dependency
you add is weighed against those numbers, and a dependency that replaces ten
lines of local code is a net loss.

**Applicable.** A prepared host works with zero downloads: `adb` and `frida`
resolve from PATH, an active venv, conda, pipx, or a custom override. Managed
downloads are explicit, single-ABI, and verified. Windows is the primary target;
macOS and Linux must keep compiling through the platform adapters.

**Practical.** Every v1.0.9 capability must remain reachable in 2.0: devices,
apps, processes, server push/start/stop, seven preflight checks with repair,
concurrent sessions, `@frida-gui` forms, profiles, diagnostics, CodeShare trust,
and the script hub. Apply the deletion test before adding a module: if deleting
it moves no complexity, it was a pass-through.

## 3. Repository map

| Path                                                              | Role                                                              |
| ----------------------------------------------------------------- | ----------------------------------------------------------------- |
| `src-tauri/`                                                      | 2.0 Rust core, Tauri config, and the 41 IPC command adapters      |
| [`frontend/`](frontend)                                           | Vue 3 workbench; `dist/` is a build artifact, never committed     |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)                    | module map, toolchain precedence, IPC contract, ADRs, roadmap     |
| [`docs/GLOSSARY.md`](docs/GLOSSARY.md)                            | canonical domain vocabulary                                       |
| [`tools/check-version.ps1`](tools/check-version.ps1)              | version SSOT gate (the only `tools/` entry)                       |
| [`.github/workflows/`](.github/workflows)                         | CI and release pipelines                                          |
| [`.github/release-notes/`](.github/release-notes)                 | bilingual release notes, one `v<version>.md` per release          |
| [`VERSION`](VERSION)                                              | product version, the single source of truth                       |
| [`FRIDA_VERSION`](FRIDA_VERSION)                                  | pinned Frida component version                                    |

## 4. Redlines

### 4.1 Git content

Build outputs, dependencies, and third-party binaries stay out of Git:
`frontend/dist/`, `frontend/node_modules/`, `src-tauri/target/`, `src-tauri/gen/`,
installer payloads, `release/`, `*.zip`, `*.exe`, `*.dll`, `*.so`, `*.pyd`,
`frida/`, and downloaded `frida-server` files. `frontend/dist/` is built per
target and is ignored; the v1.0.9 bundle tracked in Git was removed in M0. When a
build artifact appears in `git status`, fix `.gitignore` or the build path, not
the commit.

### 4.2 VERSION is the single source of truth

Four files must carry the identical version, taken from [`VERSION`](VERSION):

| File                          | Field                     |
| ----------------------------- | ------------------------- |
| `VERSION`                     | the line itself           |
| `frontend/package.json`       | `version`                 |
| `src-tauri/tauri.conf.json`   | `version`                 |
| `src-tauri/Cargo.toml`        | `[package] version`       |

The gate is [`tools/check-version.ps1`](tools/check-version.ps1). The Wails
manifest is retired: the gate reports `wails.json` as skipped and never requires
it, so the M3 deletion needed no script change. It parses
`src-tauri/Cargo.toml` inside the `[package]` table only, so dependency
`version = "…"` lines can never mask a mismatch. Bump `VERSION` first, sync the
rest, then run the gate; run it with `-SelfTest` after changing the gate itself.
A release tag must equal `v$(VERSION)`.

Two lockfiles carry the product version and are not covered by the gate, so both
must move by hand or by a tool: `frontend/package-lock.json` (the top-level
`version` and `packages[""].version`) and `src-tauri/Cargo.lock` (the
`frida-gui-helper` entry, which `cargo metadata` or any `cargo` build rewrites on
its own). Edit only the product entries; a third-party crate such as `swift-rs`
keeps whatever version it pins.

### 4.3 Commits and push

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`,
`fix:`, `refactor:`, `docs:`, `test:`, `chore:`, `ci:`, `perf:`. Subject in the
imperative, lowercase after the type, no trailing period, one concern per commit.
Examples: `docs: add 2.0 architecture blueprint`, `fix: bound session stderr
reads`, `feat(ui): add ctrl+k command palette`.

Commit or push only when the task or the user asks for it. The workflow commits
after audit. Automated workflows never run `git push`; the release pipeline
starts only from a tag a human pushed. Never force-push, never rewrite `main`,
never commit generated files.

### 4.4 UI size and styling

- Components target **≤400 lines**; **500 is the hard ceiling**. `App.vue` is a
  shell, ≤120 lines. Split by region or concern, not by extracting one-off
  helpers.
- Colour values live only in `frontend/src/styles/tokens.css`. Components use
  semantic utilities or `var(--token)`: `canvas`, `chrome`, `surface`,
  `surface-raised`, `border`, `text`, `text-muted`, `accent`, `destructive`,
  `warning`, `success`, `code-background`, `terminal-background`. A hex, `rgb()`,
  or named colour in a `.vue` file fails review.
- Dark is the default; light and system are supported through the same tokens.
  Hierarchy comes from 1px borders, not shadows or stacked cards.
- Sans for UI; `JetBrains Mono` for code, logs, versions, and paths. Icons are
  `lucide` line icons at 1.5px stroke.
- `@tauri-apps/api` is imported only in `frontend/src/lib/tauri-api.ts`.
  Components call store actions, never `invoke`.

### 4.5 Layering

Rust: `commands/` contains transport only — DTO mapping, validation, event
emission, error mapping. Business logic lives in `core/`. `cfg!(windows)` appears
only inside `platform/`. No `unwrap()` on IO, no unbounded stream reads, no
command that spawns a child without the platform adapter.

Frontend: `components → stores → lib/tauri-api → ipc`; `domain/` is pure and
imports no Vue. One copy of each piece of state. An `AppError` is handled by
`lib/errors.ts`, not per component.

### 4.6 Security and privacy

Never commit secrets, `.env`, certificates, keystores, tokens, personal logs, or
absolute local paths. Diagnostics and bundles are redacted before export: serials,
usernames, home paths, and tokens. Downloaded artifacts are SHA-256 verified and
fail closed when no digest is available; archives are checked for path traversal.
CodeShare scripts are reviewed before they run and trusted by fingerprint only
after review. The Tauri capability set stays minimal: no shell plugin, no
arbitrary filesystem scope, no remote script origin.

## 5. Verification

Run from the repository root. Report actual output; never claim a gate you did
not run.

```powershell
# Version SSOT across VERSION, frontend/package.json, tauri.conf.json, Cargo.toml
# (wails.json is retired and reported as skipped)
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

Release packaging is a separate, local check. It needs `tauri-cli` and NSIS and is
the only way to see the shipped footprint before a tag:

```powershell
# 15 MB ceiling on both artifacts, 1.5 MB on the embedded bundle
cd src-tauri
cargo tauri build --bundles nsis
cd ..

$ceiling = 15MB
$distBudget = 1572864

$artifacts = @(Get-ChildItem -Path src-tauri/target/release/frida-gui-helper.exe,
  src-tauri/target/release/bundle/nsis/*-setup.exe -ErrorAction SilentlyContinue)
foreach ($file in $artifacts) {
  "{0,-46} {1,10:N2} MB" -f $file.Name, ($file.Length / 1MB)
  if ($file.Length -ge $ceiling) { Write-Error "$($file.Name) reached the 15 MB ceiling" }
}

$dist = (Get-ChildItem frontend/dist -Recurse -File | Measure-Object Length -Sum).Sum
"frontend/dist {0:N0} bytes (budget {1:N0})" -f $dist, $distBudget
```

Definition of done for a code change: the relevant commands above pass, new
behaviour has a test at the module interface (not a private helper), no redline in
§4 is crossed, and any contract change updates [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
in the same commit.

## 6. Task recipes

**Add a Rust module.** Put it in `src-tauri/src/core/`, give it a small interface
with typed errors, hide the implementation, add unit tests through that
interface, and add a row to the module map. Wire it into `AppState`; do not call
it from another core module's internals.

**Add an IPC command.** Add the command to the matching file in `commands/`,
add request/response DTOs to `commands/dto.rs`, mirror them in
`frontend/src/ipc/types.ts`, add the row to the command table in
`docs/ARCHITECTURE.md`, and add an integration test for the group. Keep the
registered command count at 41 unless the contract table grows with it. The
command body stays under ~20 lines; anything longer belongs in `core/`.

**Add a UI component.** Place it in the owning region under
`frontend/src/components/`, consume tokens only, keep state in a store, and keep
the file under 400 lines. If it needs a new IPC call, add it through
`lib/tauri-api.ts` and a store action.

**Bump the version.** Edit `VERSION`, sync the four files in §4.2, sync both
lockfiles (§4.2), run the gate, and update release notes. A release note lives at
`.github/release-notes/v$(VERSION).md` and must keep the `{{SHA256_NSIS}}` and
`{{SHA256_PORTABLE}}` placeholders the release workflow replaces. A tag without a
matching `VERSION` fails the release workflow.

## 7. Agent behaviour

Read the relevant module and this document before writing. Prefer a test-first
red/green cycle for behaviour, especially session lifecycle, bounded reads,
storage atomicity, and parameter rendering. Do not leave `TODO` placeholders or
stub returns in delivered code. Do not reformat unrelated files. Do not weaken a
test or change a public DTO or the 41-command IPC contract to make a gate pass.
When a requirement conflicts with a redline, stop and report the conflict with
the file and line that caused it.
