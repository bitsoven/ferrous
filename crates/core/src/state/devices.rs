//! Persistent per-device user overrides (`device_meta` table).
//!
//! The discovery snapshot itself stays in memory; only user label and device
//! type overrides survive restarts.

use std::collections::HashMap;

use rusqlite::{OptionalExtension, params};

use super::{Store, sql_error};
use crate::error::Result;

const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS device_meta (
    device_key  TEXT PRIMARY KEY,
    label       TEXT,
    device_type TEXT
);";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceMeta {
    pub label: Option<String>,
    pub device_type: Option<String>,
}

pub(crate) fn migrate(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)
}

impl Store {
    pub fn device_metas(&self) -> Result<HashMap<String, DeviceMeta>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT device_key, label, device_type FROM device_meta")
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    DeviceMeta {
                        label: row.get(1)?,
                        device_type: row.get(2)?,
                    },
                ))
            })
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows.into_iter().collect())
    }

    pub fn device_meta(&self, key: &str) -> Result<Option<DeviceMeta>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT label, device_type FROM device_meta WHERE device_key = ?1",
            params![key],
            |row| {
                Ok(DeviceMeta {
                    label: row.get(0)?,
                    device_type: row.get(1)?,
                })
            },
        )
        .optional()
        .map_err(sql_error)
    }

    /// Upserts an override row; deletes it when both fields are cleared.
    pub fn set_device_meta(
        &self,
        key: &str,
        label: Option<&str>,
        device_type: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn();
        if label.is_none() && device_type.is_none() {
            conn.execute(
                "DELETE FROM device_meta WHERE device_key = ?1",
                params![key],
            )
            .map_err(sql_error)?;
            return Ok(());
        }
        conn.execute(
            "INSERT INTO device_meta (device_key, label, device_type) VALUES (?1, ?2, ?3) \
             ON CONFLICT(device_key) DO UPDATE SET label = excluded.label, device_type = excluded.device_type",
            params![key, label, device_type],
        )
        .map_err(sql_error)?;
        Ok(())
    }
}
