//! Built-in DHCPv4 persistence: server settings, static reservations, active
//! leases and declined addresses. Validation of values lives in `crate::dhcp`;
//! this module stores normalized rows and enforces uniqueness.

use std::net::Ipv4Addr;

use rusqlite::Connection;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS dhcp_settings (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    enabled         INTEGER NOT NULL DEFAULT 0,
    listen          TEXT NOT NULL DEFAULT '0.0.0.0:67',
    range_start     TEXT NOT NULL DEFAULT '',
    range_end       TEXT NOT NULL DEFAULT '',
    subnet_mask     TEXT NOT NULL DEFAULT '255.255.255.0',
    gateway         TEXT NOT NULL DEFAULT '',
    lease_time_secs INTEGER NOT NULL DEFAULT 86400,
    dns_servers     TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS dhcp_static_leases (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    mac       TEXT NOT NULL UNIQUE,
    ip        TEXT NOT NULL UNIQUE,
    hostname  TEXT
);
CREATE TABLE IF NOT EXISTS dhcp_leases (
    mac          TEXT PRIMARY KEY,
    ip           TEXT NOT NULL UNIQUE,
    hostname     TEXT,
    expires_unix INTEGER,
    static       INTEGER NOT NULL DEFAULT 0,
    updated_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS dhcp_declined (
    ip            TEXT PRIMARY KEY,
    declined_unix INTEGER NOT NULL
);";

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpSettingsRow {
    pub enabled: bool,
    pub listen: String,
    pub range_start: String,
    pub range_end: String,
    pub subnet_mask: String,
    pub gateway: String,
    pub lease_time_secs: u32,
    pub dns_servers: String,
}

impl Default for DhcpSettingsRow {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: "0.0.0.0:67".to_string(),
            range_start: String::new(),
            range_end: String::new(),
            subnet_mask: "255.255.255.0".to_string(),
            gateway: String::new(),
            lease_time_secs: 86_400,
            dns_servers: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpStaticLeaseRow {
    pub id: i64,
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLeaseRow {
    pub mac: String,
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub expires_unix: Option<i64>,
    pub is_static: bool,
    pub updated_unix: i64,
}

mod leases;
mod settings;

fn parse_ip(text: String) -> rusqlite::Result<Ipv4Addr> {
    text.parse().map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(err))
    })
}

#[cfg(test)]
mod tests;
