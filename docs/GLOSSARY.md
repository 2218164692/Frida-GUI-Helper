# Glossary

Canonical domain vocabulary for Frida GUI Helper. Entry rules live in
[GLOSSARY-FORMAT.md](GLOSSARY-FORMAT.md); architecture lives in
[ARCHITECTURE.md](ARCHITECTURE.md).

## CodeShare Trust Fingerprint

The digest of the exact script source a user reviewed and approved for a shared
**Script Template**. A run proceeds without a prompt only while the current
source still matches the trusted digest; any edit forces review again.

_Avoid_: hash cache, allowlist entry, pin.

## Device

A physical or emulated Android system reachable over USB or Wi-Fi that the
helper can address for shell, file, and injection operations. Identified by its
serial, it carries authorization, root, ABI, and server state, and owns every
**Target** and **Session**.

_Avoid_: phone, hardware, endpoint, target device.

## Diagnostic Bundle

A shareable export of the evidence around one failed **Session**: its output,
environment facts, and the matching **Diagnostic Finding**, with secrets and
personal identifiers removed. It is safe to attach to a bug report.

_Avoid_: log dump, crash report, debug output.

## Diagnostic Finding

A classified failure from a **Session** that names its likely cause and the
recovery step that most often resolves it. Findings turn raw process output into
an action the user can take.

_Avoid_: error message, exception, stack trace.

## Injection Mode

How a **Script Template** meets its **Target**: attach to a process that is
already running, or spawn the application fresh and inject during startup. The
choice changes which recovery steps apply.

_Avoid_: launch mode, run type, hook mode.

## MCP Server

The built-in, loopback-only endpoint (`http://127.0.0.1:<port>/mcp`) that exposes
the workbench to an outside agent as a JSON-RPC 2.0 tool surface. It binds
`127.0.0.1` and nothing else, speaks the Model Context Protocol, and calls the
same core modules the IPC commands call. Its bearer token is a secret shown only
in the settings panel; a request must also carry a loopback `Origin` when it
carries one at all.

_Avoid_: bridge server, automation API, MCP bridge.

## Parameter Schema

The typed inputs a **Script Template** declares, with labels, defaults, and
required flags, so a form can be generated before a run. The schema is data
about the script, never a change to its code.

_Avoid_: form config, metadata blob, variables.

## Pre-flight Check

One verification of a precondition that a **Session** depends on, such as device
authorization, root access, ABI, toolchain availability, server state, or target
presence. Running the checks produces a pass/fail report with a repair action for
each failure.

_Avoid_: validation, sanity check, health check.

## Rendered Script

A script's source after every `{{name}}` placeholder has been replaced by a
JavaScript literal built from the values that satisfy its **Parameter Schema**.
`script_params::prepare` returns it together with the parsed schema, as
`RenderedScript`. Rendering never evaluates anything and never concatenates text,
so a value can only ever appear as a literal.

_Avoid_: interpolated script, templated script, final script.

## Run Profile

A saved, named bundle of everything needed to repeat a run: **Device**,
**Target**, **Injection Mode**, script source, **Parameter Schema** values, and
server path. It is the unit of one-click re-execution.

_Avoid_: preset, configuration, job, saved run.

## Script Template

A reusable Frida script that ships with the helper or is saved locally, together
with the **Parameter Schema** it exposes and its category. The shipped catalog is
the **Script Hub**; the scripts saved on this machine are the **Local Library**,
and opening a hub template creates an unsaved document whose first save becomes a
library copy. A template becomes a **Session** only when it is run against a
**Target**.

_Avoid_: snippet, sample, plugin, payload.

## Server Artifact

The device-side Frida server executable that matches a **Device**'s ABI and the
desktop Frida version exactly. It is obtained or supplied as one verified file
per ABI, never as a multi-architecture bundle.

_Avoid_: server binary, payload, daemon.

## Session

One live injection of a script into a **Target**, owning its own output streams,
exit reason, duration, and lifecycle. Sessions are isolated from one another so
several can run and be stopped independently.

_Avoid_: connection, run, instance.

## Target

The process or installed application a **Session** acts on, identified by the
selector the user chose: process id, process name, or package name. A target may
not exist yet when the **Injection Mode** is spawn.

_Avoid_: app, process, endpoint.

## Toolchain Mode

The policy that decides which desktop executables a **Session** uses: only what
the host already provides, or a version-pinned set the helper manages itself. The
mode is visible before a run so version surprises surface early.

_Avoid_: install mode, runtime, environment, bundled mode.
