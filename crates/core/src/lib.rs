//! Ferrous DNS engine.
//!
//! Phases 0–3: serving, forwarding, blocklist filtering, cache, query log,
//! encrypted transport, and the persistent admin state behind the REST API.

mod backend;
mod cache;
pub mod config;
mod endpoint;
pub mod error;
mod filter;
mod listeners;
mod lists;
mod logquery;
mod querylog;
mod server;
mod source;
mod state;
mod tls;
mod upstream;
mod upstream_https;
mod upstream_tls;

pub use config::Config;
pub use endpoint::Upstream;
pub use error::{Error, Result};
pub use server::serve;
