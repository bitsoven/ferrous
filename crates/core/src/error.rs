//! Typed error for the `ferrous-core` crate boundary.
//!
//! Callers outside this crate match on these variants instead of receiving
//! opaque errors. Per RULES §3 there is exactly one public error type here.

use std::net::SocketAddr;
use std::time::Duration;

use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),

    #[error("config parse: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("config: {0}")]
    Config(String),

    #[error("list fetch: {0}")]
    ListFetch(String),

    #[error("query log: {0}")]
    QueryLog(String),

    #[error("tls: {0}")]
    Tls(String),

    #[error("not found")]
    NotFound,

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("state database: {0}")]
    State(String),

    #[error("dns protocol: {0}")]
    Proto(#[from] hickory_proto::ProtoError),

    #[error("dns server: {0}")]
    Server(#[from] hickory_server::net::NetError),

    #[error("cannot bind {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },

    #[error("upstream {upstream} timed out after {timeout:?}")]
    UpstreamTimeout {
        upstream: std::net::SocketAddr,
        timeout: Duration,
    },

    #[error("upstream {upstream} sent no usable answer: {reason}")]
    UpstreamBadReply {
        upstream: std::net::SocketAddr,
        reason: &'static str,
    },
}
