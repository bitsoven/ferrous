//! Built-in DHCPv4 server: settings validation, pure packet handler, UDP
//! manager and persistence. IPv4 only; no DHCPv6.

mod core;
mod manager;
mod settings;
mod wire;

#[cfg(test)]
mod tests;

pub(crate) use manager::DhcpManager;
pub(crate) use settings::{DhcpSettings, validate_static_lease};
