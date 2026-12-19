#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

pub mod cli;
pub mod client;
pub mod cutover_cli;
pub mod doors;
pub mod error;
pub mod join;
pub mod machines;
pub mod mcp;
pub mod ops;
pub mod passkey;
pub mod passkey_store;
pub mod pool;
pub mod sandbox;
pub mod secret;
pub mod server;
pub mod setup;
pub mod store;
pub mod telemetry;
pub mod token;
pub mod types;
pub mod web;

#[cfg(test)]
mod auth_code_tests;
