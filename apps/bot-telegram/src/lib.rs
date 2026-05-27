//! Sign in with QES — Telegram bot library.
//!
//! All bot-telegram modules live under this `lib` so integration tests under
//! `tests/` can import handlers and helpers directly. `main.rs` is a thin
//! binary that consumes this lib.

pub mod action;
pub mod action_config;
pub mod commands;
pub mod dialogue;
pub mod dispatch;
pub mod errors;
pub mod handlers;
pub mod http;
pub mod view;
