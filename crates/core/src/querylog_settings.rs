//! Persistent query-log policy (retention and client anonymization) in the
//! state database. Seeded from `query_log_retention_days` while the row is
//! absent; later changes through the API take precedence over config.

use rusqlite::params;

use crate::error::{Error, Result};
use crate::state::{Store, sql_error};

pub const MIN_RETENTION_DAYS: u32 = 1;
pub const MAX_RETENTION_DAYS: u32 = 365;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS querylog_settings (
    id                INTEGER PRIMARY KEY CHECK (id = 1),
    retention_days    INTEGER NOT NULL,
    anonymize_clients INTEGER NOT NULL DEFAULT 0
);";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryLogSettings {
    pub retention_days: u32,
    pub anonymize_clients: bool,
}

pub(crate) fn migrate(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)
}

pub(crate) fn validate_retention(days: u32) -> Result<()> {
    if !(MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(&days) {
        return Err(Error::Config(format!(
            "retentionDays must be between {MIN_RETENTION_DAYS} and {MAX_RETENTION_DAYS}"
        )));
    }
    Ok(())
}

impl Store {
    /// Returns the saved settings, inserting `default_retention_days` first
    /// when no row exists yet.
    pub fn querylog_settings(&self, default_retention_days: u32) -> Result<QueryLogSettings> {
        let fallback = default_retention_days.clamp(MIN_RETENTION_DAYS, MAX_RETENTION_DAYS);
        let conn = self.conn();
        conn.execute(
            "INSERT OR IGNORE INTO querylog_settings (id, retention_days, anonymize_clients) VALUES (1, ?1, 0)",
            params![i64::from(fallback)],
        )
        .map_err(sql_error)?;
        conn.query_row(
            "SELECT retention_days, anonymize_clients FROM querylog_settings WHERE id = 1",
            [],
            |row| {
                let stored = row.get::<_, i64>(0)?;
                let retention_days = u32::try_from(stored)
                    .ok()
                    .filter(|days| (MIN_RETENTION_DAYS..=MAX_RETENTION_DAYS).contains(days))
                    .unwrap_or(fallback);
                Ok(QueryLogSettings {
                    retention_days,
                    anonymize_clients: row.get::<_, i64>(1)? != 0,
                })
            },
        )
        .map_err(sql_error)
    }

    pub fn set_querylog_settings(&self, settings: &QueryLogSettings) -> Result<()> {
        validate_retention(settings.retention_days)?;
        let conn = self.conn();
        conn.execute(
            "INSERT INTO querylog_settings (id, retention_days, anonymize_clients) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET retention_days = excluded.retention_days, anonymize_clients = excluded.anonymize_clients",
            params![
                i64::from(settings.retention_days),
                i64::from(settings.anonymize_clients)
            ],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
