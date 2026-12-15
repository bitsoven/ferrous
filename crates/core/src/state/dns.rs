//! Persisted runtime DNS settings: a single JSON row seeded on first start.

use rusqlite::{Connection, OptionalExtension, params};

use super::{Store, sql_error};
use crate::error::Result;

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dns_settings (
            id     INTEGER PRIMARY KEY CHECK (id = 1),
            value  TEXT NOT NULL
        );",
    )
}

impl Store {
    pub fn dns_settings(&self) -> Result<Option<String>> {
        let conn = self.conn();
        conn.query_row("SELECT value FROM dns_settings WHERE id = 1", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(sql_error)
    }

    pub fn set_dns_settings(&self, json: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO dns_settings (id, value) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET value = excluded.value",
            params![json],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}
