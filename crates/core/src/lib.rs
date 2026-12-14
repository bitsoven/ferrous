//! Ferrous DNS engine.
//!
//! Phases 0–2: serving, forwarding, blocklist filtering, response caching and
//! the bounded SQLite query log. The web API lands in a later phase (PLAN.md).

mod cache;
pub mod config;
pub mod error;
pub mod lists;
mod querylog;
mod server;
mod tls;
mod upstream;

pub use config::Config;
pub use error::{Error, Result};
pub use lists::Filter;
pub use server::serve;
