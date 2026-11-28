//! IPC transport layer.
//!
//! Every module here is a thin adapter: validate the request, call one core
//! module, map the result onto a DTO, and map failures onto
//! [`AppError`](crate::error::AppError). Behaviour never lives in a command.

pub mod health;
