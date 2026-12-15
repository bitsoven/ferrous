//! Versioned, non-secret configuration backup and restore.
//!
//! [`export`] reads the managed configuration sections from the store;
//! [`restore`] validates the whole document first, then replaces every managed
//! section inside one SQLite transaction. Users, sessions, API tokens,
//! WireGuard data, the alert webhook, query history and dynamic DHCP state are
//! never exported or touched by a restore.

mod export;
mod restore;
mod types;
mod validate;
mod validate_system;

#[cfg(test)]
mod tests;

pub(crate) use export::export;
pub(crate) use restore::restore;

use crate::error::Error;

pub(super) fn config_error(message: impl Into<String>) -> Error {
    Error::Config(message.into())
}
