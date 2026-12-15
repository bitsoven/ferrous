//! Blocked-services persistence: global windows and per-client overrides.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ferrous_api::ServiceSchedule;
use rusqlite::{Connection, params};

use super::{Store, sql_error};
use crate::error::{Error, Result};
use crate::services::schedule::{ALWAYS_ON, normalize, validate_schedule};

const SERVICES_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS service_blocks (
    service_id    TEXT PRIMARY KEY,
    days_mask     INTEGER NOT NULL,
    start_minute  INTEGER NOT NULL,
    end_minute    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS client_services (
    client_id   INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    service_id  TEXT NOT NULL,
    PRIMARY KEY (client_id, service_id)
);";

/// Adds the client override flag to pre-existing databases, then creates the
/// blocked-services tables.
pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    crate::guardian_store::ensure_column(
        conn,
        "clients",
        "services_override",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    conn.execute_batch(SERVICES_SCHEMA)
}

/// One globally enabled service; `schedule` is `None` when always on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceBlockRow {
    pub service_id: String,
    pub schedule: Option<ServiceSchedule>,
}

impl Store {
    /// Global enabled services, ordered by id.
    pub fn service_blocks(&self) -> Result<Vec<ServiceBlockRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(
                "SELECT service_id, days_mask, start_minute, end_minute \
                 FROM service_blocks ORDER BY service_id",
            )
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], |row| {
                Ok(ServiceBlockRow {
                    service_id: row.get(0)?,
                    schedule: stored_schedule(row.get(1)?, row.get(2)?, row.get(3)?),
                })
            })
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    /// Replaces the global enabled set atomically.
    pub fn replace_service_blocks(&self, rows: &[ServiceBlockRow]) -> Result<()> {
        for row in rows {
            if let Some(schedule) = &row.schedule {
                validate_schedule(schedule)?;
            }
        }
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        tx.execute("DELETE FROM service_blocks", [])
            .map_err(sql_error)?;
        for row in rows {
            let schedule = normalize(row.schedule).unwrap_or(ALWAYS_ON);
            tx.execute(
                "INSERT OR REPLACE INTO service_blocks \
                 (service_id, days_mask, start_minute, end_minute) VALUES (?1, ?2, ?3, ?4)",
                params![
                    row.service_id,
                    i64::from(schedule.days_mask),
                    i64::from(schedule.start_minute),
                    i64::from(schedule.end_minute)
                ],
            )
            .map_err(sql_error)?;
        }
        tx.commit().map_err(sql_error)
    }

    /// Adds one global service block without touching existing rows; returns
    /// `false` when the service is already enabled. Used by configuration
    /// imports, which merge instead of replacing the current set.
    pub fn add_service_block(
        &self,
        service_id: &str,
        schedule: Option<ServiceSchedule>,
    ) -> Result<bool> {
        if crate::services::find(service_id).is_none() {
            return Err(Error::Config(format!("unknown service `{service_id}`")));
        }
        if let Some(schedule) = &schedule {
            validate_schedule(schedule)?;
        }
        let schedule = normalize(schedule).unwrap_or(ALWAYS_ON);
        let conn = self.conn();
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO service_blocks \
                 (service_id, days_mask, start_minute, end_minute) VALUES (?1, ?2, ?3, ?4)",
                params![
                    service_id,
                    i64::from(schedule.days_mask),
                    i64::from(schedule.start_minute),
                    i64::from(schedule.end_minute)
                ],
            )
            .map_err(sql_error)?;
        Ok(changed > 0)
    }

    /// Enabled clients with `services_override = 1`, keyed by IP. Clients with
    /// an empty override still appear so they do not inherit the global set.
    pub fn client_service_overrides(&self) -> Result<HashMap<IpAddr, HashSet<String>>> {
        let rows: Vec<(String, Option<String>)> = {
            let conn = self.conn();
            let mut statement = conn
                .prepare(
                    "SELECT c.ip, cs.service_id FROM clients c \
                     LEFT JOIN client_services cs ON cs.client_id = c.id \
                     WHERE c.enabled = 1 AND c.services_override = 1",
                )
                .map_err(sql_error)?;
            statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(sql_error)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(sql_error)?
        };

        let mut overrides: HashMap<IpAddr, HashSet<String>> = HashMap::new();
        for (ip_text, service_id) in rows {
            let ip = ip_text
                .parse::<IpAddr>()
                .map_err(|_| Error::State(format!("client has invalid IP `{ip_text}`")))?;
            let entry = overrides.entry(ip).or_default();
            if let Some(id) = service_id {
                entry.insert(id);
            }
        }
        Ok(overrides)
    }

    /// Stores a client's override flag and custom set atomically. When
    /// `services_override` is false the custom ids are cleared.
    pub fn set_client_services(
        &self,
        client_id: i64,
        services_override: bool,
        service_ids: &[String],
    ) -> Result<()> {
        for id in service_ids {
            if crate::services::find(id).is_none() {
                return Err(Error::Config(format!("unknown service `{id}`")));
            }
        }
        let conn = self.conn();
        let tx = conn.unchecked_transaction().map_err(sql_error)?;
        let changed = tx
            .execute(
                "UPDATE clients SET services_override = ?2 WHERE id = ?1",
                params![client_id, services_override],
            )
            .map_err(sql_error)?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        tx.execute(
            "DELETE FROM client_services WHERE client_id = ?1",
            params![client_id],
        )
        .map_err(sql_error)?;
        if services_override {
            for id in service_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO client_services (client_id, service_id) VALUES (?1, ?2)",
                    params![client_id, id],
                )
                .map_err(sql_error)?;
            }
        }
        tx.commit().map_err(sql_error)
    }

    /// Custom service ids stored for a client, ordered by id.
    pub(super) fn client_service_ids(&self, client_id: i64) -> Result<Vec<String>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare(
                "SELECT service_id FROM client_services WHERE client_id = ?1 ORDER BY service_id",
            )
            .map_err(sql_error)?;
        statement
            .query_map(params![client_id], |row| row.get::<_, String>(0))
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)
    }
}

fn stored_schedule(days_mask: i64, start_minute: i64, end_minute: i64) -> Option<ServiceSchedule> {
    let schedule = ServiceSchedule {
        days_mask: days_mask.clamp(0, 127) as u8,
        start_minute: start_minute.clamp(0, 1439) as u16,
        end_minute: end_minute.clamp(1, 1440) as u16,
    };
    normalize(Some(schedule))
}

#[cfg(test)]
mod tests;
