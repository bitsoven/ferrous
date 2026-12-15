//! Guardian Mode persistence (Phase 4): quotas, settings, time requests and
//! granted minutes. Kept beside `state.rs` so both files stay small.

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{Error, Result};
use crate::state::{Store, conflict_or, sql_error, validate_category};

const GUARDIAN_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS quotas (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id  INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    category   TEXT NOT NULL,
    minutes    INTEGER NOT NULL,
    days_mask  INTEGER NOT NULL DEFAULT 127,
    UNIQUE (client_id, category)
);
CREATE TABLE IF NOT EXISTS time_requests (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id     INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    category      TEXT NOT NULL,
    minutes       INTEGER NOT NULL,
    status        TEXT NOT NULL DEFAULT 'pending',
    created_unix  INTEGER NOT NULL,
    decided_unix  INTEGER
);
CREATE TABLE IF NOT EXISTS grants (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id  INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    category   TEXT NOT NULL,
    day        TEXT NOT NULL,
    minutes    INTEGER NOT NULL
);";

pub(crate) const HOUSEHOLD_PAUSED: &str = "household_paused";
const HOUSEHOLD_PAUSED_UNTIL: &str = "household_paused_until";
pub(crate) const ALERT_CATEGORIES: &str = "alert_categories";
const MAX_QUOTA_MINUTES: u32 = 1440;
const MAX_REQUEST_MINUTES: u32 = 240;

/// Migrates databases created before Phase 4, then creates the new tables.
pub(crate) fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    ensure_column(conn, "lists", "category", "TEXT NOT NULL DEFAULT 'ads'")?;
    ensure_column(conn, "lists", "action", "TEXT NOT NULL DEFAULT 'block'")?;
    ensure_column(conn, "clients", "paused", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_column(conn, "clients", "paused_until", "INTEGER")?;
    conn.execute_batch(GUARDIAN_SCHEMA)
}

pub(crate) fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    ddl: &str,
) -> rusqlite::Result<()> {
    let existing: Vec<String> = {
        let mut statement = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        statement
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<std::result::Result<Vec<_>, _>>()?
    };
    if !existing.iter().any(|name| name == column) {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}"))?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaRow {
    pub id: i64,
    pub client_id: i64,
    pub category: String,
    pub minutes: u32,
    pub days_mask: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimeRequestRow {
    pub id: i64,
    pub client_id: i64,
    pub client_name: String,
    pub client_ip: String,
    pub category: String,
    pub minutes: u32,
    pub status: String,
    pub created_unix: i64,
    pub decided_unix: Option<i64>,
}

const TIME_REQUEST_SELECT: &str = "\
SELECT r.id, r.client_id, c.name, c.ip, r.category, r.minutes, r.status, r.created_unix, r.decided_unix
FROM time_requests r JOIN clients c ON c.id = r.client_id";

impl Store {
    // ---------------------------------------------------------- settings ----

    pub fn setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT value FROM settings WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(sql_error)?;
        Ok(())
    }

    /// Restored alert categories; `None` means the configured default applies.
    pub fn alert_categories(&self) -> Result<Option<Vec<String>>> {
        let Some(raw) = self.setting(ALERT_CATEGORIES)? else {
            return Ok(None);
        };
        let categories = raw
            .split(',')
            .filter(|part| !part.is_empty())
            .map(str::to_string)
            .collect();
        Ok(Some(categories))
    }

    pub fn household_paused(&self) -> Result<bool> {
        Ok(self.setting(HOUSEHOLD_PAUSED)?.as_deref() == Some("1"))
    }

    pub fn household_paused_until(&self) -> Result<Option<i64>> {
        Ok(self
            .setting(HOUSEHOLD_PAUSED_UNTIL)?
            .and_then(|value| value.parse::<i64>().ok()))
    }

    /// Indefinite pause/resume; clears any timed-pause expiry.
    pub fn set_household_paused(&self, paused: bool) -> Result<()> {
        self.set_setting(HOUSEHOLD_PAUSED, if paused { "1" } else { "0" })?;
        self.set_setting(HOUSEHOLD_PAUSED_UNTIL, "")
    }

    pub fn set_household_paused_until(&self, until: i64) -> Result<()> {
        self.set_setting(HOUSEHOLD_PAUSED, "1")?;
        self.set_setting(HOUSEHOLD_PAUSED_UNTIL, &until.to_string())
    }

    // ------------------------------------------------------------ quotas ----

    pub fn quotas(&self) -> Result<Vec<QuotaRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT id, client_id, category, minutes, days_mask FROM quotas ORDER BY client_id, category")
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], quota_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    pub fn quota(&self, id: i64) -> Result<Option<QuotaRow>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, client_id, category, minutes, days_mask FROM quotas WHERE id = ?1",
            params![id],
            quota_row,
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn insert_quota(
        &self,
        client_id: i64,
        category: &str,
        minutes: u32,
        days_mask: u8,
    ) -> Result<QuotaRow> {
        let category = validate_category(category)?;
        validate_quota(minutes, days_mask)?;
        if self.client(client_id)?.is_none() {
            return Err(Error::NotFound);
        }
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO quotas (client_id, category, minutes, days_mask) VALUES (?1, ?2, ?3, ?4)",
                params![client_id, category, i64::from(minutes), i64::from(days_mask)],
            )
            .map_err(|err| conflict_or(err, format!("quota for category {category} already exists")))?;
        }
        let id = self.conn().last_insert_rowid();
        self.quota(id)?
            .ok_or_else(|| Error::State("quota disappeared".into()))
    }

    pub fn update_quota(
        &self,
        id: i64,
        minutes: Option<u32>,
        days_mask: Option<u8>,
    ) -> Result<QuotaRow> {
        let existing = self.quota(id)?.ok_or(Error::NotFound)?;
        let minutes = minutes.unwrap_or(existing.minutes);
        let days_mask = days_mask.unwrap_or(existing.days_mask);
        validate_quota(minutes, days_mask)?;
        self.execute(
            "UPDATE quotas SET minutes = ?2, days_mask = ?3 WHERE id = ?1",
            params![id, i64::from(minutes), i64::from(days_mask)],
        )?;
        self.quota(id)?.ok_or(Error::NotFound)
    }

    pub fn delete_quota(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM quotas WHERE id = ?1", params![id])
    }

    // ----------------------------------------------------- time requests ----

    pub fn create_time_request(
        &self,
        client_id: i64,
        category: &str,
        minutes: u32,
        now: i64,
    ) -> Result<TimeRequestRow> {
        let category = validate_category(category)?;
        if !(1..=MAX_REQUEST_MINUTES).contains(&minutes) {
            return Err(Error::Config(format!(
                "minutes must be 1..={MAX_REQUEST_MINUTES}"
            )));
        }
        if self.client(client_id)?.is_none() {
            return Err(Error::NotFound);
        }
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO time_requests (client_id, category, minutes, status, created_unix) VALUES (?1, ?2, ?3, 'pending', ?4)",
                params![client_id, category, i64::from(minutes), now],
            )
            .map_err(sql_error)?;
        }
        let id = self.conn().last_insert_rowid();
        self.time_request(id)?.ok_or(Error::NotFound)
    }

    pub fn time_request(&self, id: i64) -> Result<Option<TimeRequestRow>> {
        let conn = self.conn();
        conn.query_row(
            &format!("{TIME_REQUEST_SELECT} WHERE r.id = ?1"),
            params![id],
            time_request_row,
        )
        .optional()
        .map_err(sql_error)
    }

    /// Lists requests, newest first. `status` is `None`/`all` or a status name.
    pub fn time_requests(&self, status: Option<&str>) -> Result<Vec<TimeRequestRow>> {
        let conn = self.conn();
        let rows = match status {
            None | Some("all") => {
                let mut statement = conn
                    .prepare(&format!("{TIME_REQUEST_SELECT} ORDER BY r.id DESC"))
                    .map_err(sql_error)?;
                statement
                    .query_map([], time_request_row)
                    .map_err(sql_error)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(sql_error)?
            }
            Some(status) => {
                let mut statement = conn
                    .prepare(&format!(
                        "{TIME_REQUEST_SELECT} WHERE r.status = ?1 ORDER BY r.id DESC"
                    ))
                    .map_err(sql_error)?;
                statement
                    .query_map(params![status], time_request_row)
                    .map_err(sql_error)?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(sql_error)?
            }
        };
        Ok(rows)
    }

    /// Approves or denies a pending request. Approval grants its minutes for
    /// `day` (the client's local date, YYYY-MM-DD).
    pub fn decide_time_request(
        &self,
        id: i64,
        approve: bool,
        now: i64,
        day: &str,
    ) -> Result<TimeRequestRow> {
        let request = self.time_request(id)?.ok_or(Error::NotFound)?;
        if request.status != "pending" {
            return Err(Error::Conflict(format!(
                "request {id} was already {}",
                request.status
            )));
        }
        let status = if approve { "approved" } else { "denied" };
        self.execute(
            "UPDATE time_requests SET status = ?2, decided_unix = ?3 WHERE id = ?1",
            params![id, status, now],
        )?;
        if approve {
            self.execute(
                "INSERT INTO grants (client_id, category, day, minutes) VALUES (?1, ?2, ?3, ?4)",
                params![
                    request.client_id,
                    request.category,
                    day,
                    i64::from(request.minutes)
                ],
            )?;
        }
        self.time_request(id)?.ok_or(Error::NotFound)
    }

    /// Extra minutes granted for one client/category on `day`.
    pub fn granted_minutes(&self, client_id: i64, category: &str, day: &str) -> Result<u32> {
        let conn = self.conn();
        let total: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(minutes), 0) FROM grants WHERE client_id = ?1 AND category = ?2 AND day = ?3",
                params![client_id, category, day],
                |row| row.get(0),
            )
            .map_err(sql_error)?;
        Ok(u32::try_from(total).unwrap_or(u32::MAX))
    }
}

pub(crate) fn validate_quota(minutes: u32, days_mask: u8) -> Result<()> {
    if !(1..=MAX_QUOTA_MINUTES).contains(&minutes) {
        return Err(Error::Config(format!(
            "minutes must be 1..={MAX_QUOTA_MINUTES}"
        )));
    }
    if days_mask == 0 || days_mask > 0b0111_1111 {
        return Err(Error::Config(
            "daysMask must be 1..=127 (bit 0 = Monday .. bit 6 = Sunday)".into(),
        ));
    }
    Ok(())
}

fn quota_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<QuotaRow> {
    Ok(QuotaRow {
        id: row.get(0)?,
        client_id: row.get(1)?,
        category: row.get(2)?,
        minutes: row.get::<_, i64>(3)?.clamp(0, i64::from(u32::MAX)) as u32,
        days_mask: row.get::<_, i64>(4)?.clamp(0, 127) as u8,
    })
}

fn time_request_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TimeRequestRow> {
    Ok(TimeRequestRow {
        id: row.get(0)?,
        client_id: row.get(1)?,
        client_name: row.get(2)?,
        client_ip: row.get(3)?,
        category: row.get(4)?,
        minutes: row.get::<_, i64>(5)?.clamp(0, i64::from(u32::MAX)) as u32,
        status: row.get(6)?,
        created_unix: row.get(7)?,
        decided_unix: row.get(8)?,
    })
}

#[cfg(test)]
mod tests;
