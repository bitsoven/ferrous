//! Persisted TLS/DoH listener settings and certificate metadata: a single
//! JSON row seeded on first start from the legacy config fields.

use rusqlite::{Connection, OptionalExtension, params};

use super::{Store, sql_error};
use crate::error::Result;

pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS encryption_settings (
            id     INTEGER PRIMARY KEY CHECK (id = 1),
            value  TEXT NOT NULL
        );",
    )
}

impl Store {
    pub fn encryption_settings(&self) -> Result<Option<String>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT value FROM encryption_settings WHERE id = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn set_encryption_settings(&self, json: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO encryption_settings (id, value) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET value = excluded.value",
            params![json],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}
