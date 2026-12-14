//! Ferrous DNS engine.
//!
//! Phase 0: packet serving and upstream forwarding only. Filtering, matching
//! and the web API land in later phases (see PLAN.md).

pub mod config;
pub mod error;
mod server;
mod upstream;

pub use config::Config;
pub use error::{Error, Result};
pub use server::serve;
