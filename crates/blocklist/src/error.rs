//! Typed error for the `ferrous-blocklist` crate boundary.
//!
//! Parsing a list is deliberately infallible per line: a malformed line is
//! counted and skipped so one bad entry cannot reject a 200k-line list. The
//! error type here covers only failures that stop the whole load.

use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("unknown list format `{0}` (expected auto, hosts, abp, or plain)")]
    UnknownFormat(String),
    #[error("invalid blocklist snapshot: {0}")]
    InvalidSnapshot(String),
}
