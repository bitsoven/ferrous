//! Global Safe Search setting persistence.

use rusqlite::{Connection, OptionalExtension, params};

use super::{Store, sql_error};
use crate::error::Result;

const SETTINGS_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS safety_settings (
    id                   INTEGER PRIMARY KEY CHECK (id = 1),
    safe_search_enabled  INTEGER NOT NULL DEFAULT 0
);";

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SETTINGS_SCHEMA)
}

impl Store {
    /// Defaults to disabled until explicitly enabled through the API.
    pub fn safe_search_enabled(&self) -> Result<bool> {
        let conn = self.conn();
        let enabled: Option<i64> = conn
            .query_row(
                "SELECT safe_search_enabled FROM safety_settings WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(sql_error)?;
        Ok(enabled.unwrap_or(0) != 0)
    }

    pub fn set_safe_search_enabled(&self, enabled: bool) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO safety_settings (id, safe_search_enabled) VALUES (1, ?1) \
             ON CONFLICT(id) DO UPDATE SET safe_search_enabled = excluded.safe_search_enabled",
            params![enabled],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}
