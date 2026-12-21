//! Ferrous DNS engine.
//!
//! Phases 0–4: serving, forwarding, blocklist filtering, cache, query log,
//! encrypted transport, persistent admin state behind the REST API, and
//! Guardian Mode (pauses, usage quotas, time requests, attempt alerts).

mod auth;
mod auth_store;
mod backend;
mod backup;
mod blocking;
mod cache;
pub mod config;
mod devices;
mod dhcp;
mod dns_settings;
mod encryption;
mod endpoint;
pub mod error;
mod filter;
mod guardian;
mod guardian_store;
mod list_cache;
mod listeners;
mod lists;
mod logquery;
mod migrate;
mod presets;
mod querylog;
mod querylog_settings;
mod reply;
mod risk_category;
mod rules;
mod safety;
mod server;
mod services;
mod source;
mod state;
mod tls;
mod upstream;
mod upstream_https;
mod upstream_tls;
mod wg;
mod wg_bridge;
mod wg_manager;
mod wg_registry;
mod wg_settings;
mod wg_store;

pub use auth::{UserRow, hash_password, validate_password, validate_username};
pub use config::Config;
pub use endpoint::Upstream;
pub use error::{Error, Result};
pub use migrate::{ImportReport, import_adguard, import_adlists_file, import_pihole};
pub use server::serve;
pub use state::Store;
