//! Persistent admin state (Phase 3): blocklist subscriptions and clients.
//!
//! SQLite is the source of truth once the database exists; TOML list settings
//! only seed an empty database. The API mutates this store, and the filtering
//! layer is rebuilt from it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};

use crate::error::{Error, Result};

const SCHEMA: &str = "\
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS lists (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    url             TEXT NOT NULL UNIQUE,
    format          TEXT NOT NULL DEFAULT 'auto',
    interval_hours  INTEGER NOT NULL DEFAULT 24,
    enabled         INTEGER NOT NULL DEFAULT 1,
    blocked_rules   INTEGER NOT NULL DEFAULT 0,
    allowed_rules   INTEGER NOT NULL DEFAULT 0,
    skipped         INTEGER NOT NULL DEFAULT 0,
    bad_regex       INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    updated_unix    INTEGER
);
CREATE TABLE IF NOT EXISTS clients (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT NOT NULL,
    ip       TEXT NOT NULL UNIQUE,
    enabled  INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS client_lists (
    client_id  INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    list_id    INTEGER NOT NULL REFERENCES lists(id) ON DELETE CASCADE,
    PRIMARY KEY (client_id, list_id)
);
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRow {
    pub id: i64,
    pub url: String,
    pub format: String,
    pub interval_hours: u64,
    pub enabled: bool,
    pub blocked_rules: usize,
    pub allowed_rules: usize,
    pub skipped: usize,
    pub bad_regex: usize,
    pub last_error: Option<String>,
    pub updated_unix: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRow {
    pub id: i64,
    pub name: String,
    pub ip: IpAddr,
    pub enabled: bool,
    pub list_ids: Vec<i64>,
}

/// A subscription derived from config, used to seed an empty database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedList {
    pub url: String,
    pub format: String,
    pub interval_hours: u64,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Opens the state database, or an in-memory one when `path` is `None`.
    pub fn open(path: Option<&Path>) -> Result<Self> {
        let conn = match path {
            Some(path) => Connection::open(path).map_err(sql_error)?,
            None => Connection::open_in_memory().map_err(sql_error)?,
        };
        conn.execute_batch(&format!("PRAGMA journal_mode=WAL;{SCHEMA}"))
            .map_err(sql_error)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // ------------------------------------------------------------- lists ----

    pub fn lists(&self) -> Result<Vec<ListRow>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT id, url, format, interval_hours, enabled, blocked_rules, allowed_rules, skipped, bad_regex, last_error, updated_unix FROM lists ORDER BY id")
            .map_err(sql_error)?;
        let rows = statement
            .query_map([], list_row)
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)?;
        Ok(rows)
    }

    pub fn enabled_lists(&self) -> Result<Vec<ListRow>> {
        Ok(self
            .lists()?
            .into_iter()
            .filter(|list| list.enabled)
            .collect())
    }

    pub fn list(&self, id: i64) -> Result<Option<ListRow>> {
        let conn = self.conn();
        conn.query_row(
            "SELECT id, url, format, interval_hours, enabled, blocked_rules, allowed_rules, skipped, bad_regex, last_error, updated_unix FROM lists WHERE id = ?1",
            params![id],
            list_row,
        )
        .optional()
        .map_err(sql_error)
    }

    pub fn insert_list(&self, url: &str, format: &str, interval_hours: u64) -> Result<ListRow> {
        let interval = i64::try_from(interval_hours)
            .map_err(|_| Error::Config("interval_hours too large".into()))?;
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO lists (url, format, interval_hours) VALUES (?1, ?2, ?3)",
                params![url, format, interval],
            )
            .map_err(|err| conflict_or(err, format!("list already exists: {url}")))?;
        }
        let conn = self.conn();
        let id = conn.last_insert_rowid();
        conn.query_row(
            "SELECT id, url, format, interval_hours, enabled, blocked_rules, allowed_rules, skipped, bad_regex, last_error, updated_unix FROM lists WHERE id = ?1",
            params![id],
            list_row,
        )
        .map_err(sql_error)
    }

    pub fn set_list_enabled(&self, id: i64, enabled: bool) -> Result<()> {
        self.execute(
            "UPDATE lists SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        )
    }

    pub fn set_list_interval(&self, id: i64, interval_hours: u64) -> Result<()> {
        let interval = i64::try_from(interval_hours)
            .map_err(|_| Error::Config("interval_hours too large".into()))?;
        self.execute(
            "UPDATE lists SET interval_hours = ?2 WHERE id = ?1",
            params![id, interval],
        )
    }

    pub fn delete_list(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM lists WHERE id = ?1", params![id])
    }

    /// Records the outcome of one load/refresh attempt.
    pub fn record_list_load(&self, id: i64, report: &crate::source::LoadOutcome) -> Result<()> {
        self.execute(
            "UPDATE lists SET blocked_rules = ?2, allowed_rules = ?3, skipped = ?4, bad_regex = ?5, last_error = ?6, updated_unix = ?7 WHERE id = ?1",
            params![
                id,
                report.blocked as i64,
                report.allowed as i64,
                report.skipped as i64,
                report.bad_regex as i64,
                report.error.clone(),
                unix_now()
            ],
        )
    }

    /// Inserts every seed whose URL is not already present. Returns how many
    /// were added, so startup can tell the operator what happened.
    pub fn seed_lists(&self, seeds: &[SeedList]) -> Result<usize> {
        let existing = self.lists()?;
        if !existing.is_empty() {
            return Ok(0);
        }
        let mut added = 0;
        for seed in seeds {
            self.insert_list(&seed.url, &seed.format, seed.interval_hours)?;
            added += 1;
        }
        Ok(added)
    }

    // ----------------------------------------------------------- clients ----

    pub fn clients(&self) -> Result<Vec<ClientRow>> {
        let base: Vec<(i64, String, String, bool)> = {
            let conn = self.conn();
            let mut statement = conn
                .prepare("SELECT id, name, ip, enabled FROM clients ORDER BY id")
                .map_err(sql_error)?;
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get::<_, i64>(3)? != 0,
                    ))
                })
                .map_err(sql_error)?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(sql_error)?
        };

        base.into_iter()
            .map(|(id, name, ip_text, enabled)| {
                let ip = ip_text
                    .parse::<IpAddr>()
                    .map_err(|_| Error::State(format!("client {id} has invalid IP `{ip_text}`")))?;
                Ok(ClientRow {
                    id,
                    name,
                    ip,
                    enabled,
                    list_ids: self.client_list_ids(id)?,
                })
            })
            .collect()
    }

    pub fn client(&self, id: i64) -> Result<Option<ClientRow>> {
        Ok(self.clients()?.into_iter().find(|client| client.id == id))
    }

    pub fn insert_client(&self, name: &str, ip: IpAddr, list_ids: &[i64]) -> Result<ClientRow> {
        self.require_lists(list_ids)?;
        {
            let conn = self.conn();
            conn.execute(
                "INSERT INTO clients (name, ip) VALUES (?1, ?2)",
                params![name, ip.to_string()],
            )
            .map_err(|err| conflict_or(err, format!("client already exists for {ip}")))?;
        }
        let id = self.conn().last_insert_rowid();
        for list_id in list_ids {
            self.execute(
                "INSERT OR IGNORE INTO client_lists (client_id, list_id) VALUES (?1, ?2)",
                params![id, list_id],
            )?;
        }
        self.client(id)?
            .ok_or_else(|| Error::State("client disappeared after insert".into()))
    }

    pub fn set_client_name(&self, id: i64, name: &str) -> Result<()> {
        self.execute(
            "UPDATE clients SET name = ?2 WHERE id = ?1",
            params![id, name],
        )
    }

    pub fn set_client_enabled(&self, id: i64, enabled: bool) -> Result<()> {
        self.execute(
            "UPDATE clients SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        )
    }

    pub fn set_client_lists(&self, id: i64, list_ids: &[i64]) -> Result<()> {
        self.require_lists(list_ids)?;
        {
            let conn = self.conn();
            conn.execute("DELETE FROM client_lists WHERE client_id = ?1", params![id])
                .map_err(sql_error)?;
        }
        for list_id in list_ids {
            self.execute(
                "INSERT OR IGNORE INTO client_lists (client_id, list_id) VALUES (?1, ?2)",
                params![id, list_id],
            )?;
        }
        Ok(())
    }

    pub fn delete_client(&self, id: i64) -> Result<()> {
        self.execute("DELETE FROM clients WHERE id = ?1", params![id])
    }

    /// Enabled clients that have at least one assigned list, by IP.
    pub fn client_scopes(&self) -> Result<HashMap<IpAddr, Vec<i64>>> {
        let mut scopes = HashMap::new();
        for client in self.clients()? {
            if client.enabled && !client.list_ids.is_empty() {
                scopes.insert(client.ip, client.list_ids);
            }
        }
        Ok(scopes)
    }

    pub fn count_clients(&self) -> Result<usize> {
        let conn = self.conn();
        conn.query_row("SELECT count(*) FROM clients", [], |row| {
            row.get::<_, i64>(0)
        })
        .map(|count| count as usize)
        .map_err(sql_error)
    }

    fn require_lists(&self, list_ids: &[i64]) -> Result<()> {
        for list_id in list_ids {
            if self.list(*list_id)?.is_none() {
                return Err(Error::Config(format!(
                    "client references unknown list {list_id}"
                )));
            }
        }
        Ok(())
    }

    fn client_list_ids(&self, client_id: i64) -> Result<Vec<i64>> {
        let conn = self.conn();
        let mut statement = conn
            .prepare("SELECT list_id FROM client_lists WHERE client_id = ?1 ORDER BY list_id")
            .map_err(sql_error)?;
        statement
            .query_map(params![client_id], |row| row.get::<_, i64>(0))
            .map_err(sql_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_error)
    }

    fn execute(&self, sql: &str, params: impl rusqlite::Params) -> Result<()> {
        let conn = self.conn();
        let changed = conn.execute(sql, params).map_err(sql_error)?;
        if changed == 0 {
            return Err(Error::NotFound);
        }
        Ok(())
    }
}

fn list_row(row: &Row<'_>) -> rusqlite::Result<ListRow> {
    Ok(ListRow {
        id: row.get(0)?,
        url: row.get(1)?,
        format: row.get(2)?,
        interval_hours: row.get::<_, i64>(3)?.max(1) as u64,
        enabled: row.get::<_, i64>(4)? != 0,
        blocked_rules: row.get::<_, i64>(5)? as usize,
        allowed_rules: row.get::<_, i64>(6)? as usize,
        skipped: row.get::<_, i64>(7)? as usize,
        bad_regex: row.get::<_, i64>(8)? as usize,
        last_error: row.get(9)?,
        updated_unix: row.get(10)?,
    })
}

fn sql_error(err: rusqlite::Error) -> Error {
    Error::State(err.to_string())
}

fn conflict_or(err: rusqlite::Error, message: String) -> Error {
    match &err {
        rusqlite::Error::SqliteFailure(code, _) if code.code == ErrorCode::ConstraintViolation => {
            Error::Conflict(message)
        }
        _ => Error::State(err.to_string()),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[cfg(test)]
mod tests;
