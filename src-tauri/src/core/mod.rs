//! Deep, zero-network core modules (docs/ARCHITECTURE.md §4).
//!
//! Every module here is a port of a v1.0.9 Go engine with the same external
//! behaviour: a small interface, typed errors, and no Tauri, no window, and no
//! network unless the module owns one. Callers are `commands/*` only.

pub mod adb;
pub mod codeshare;
pub mod diagnostics;
pub mod frida;
pub mod mcp;
pub mod operations;
pub mod preflight;
pub mod script_hub;
pub mod script_params;
pub mod storage;
pub mod toolchain;
pub mod updater;
